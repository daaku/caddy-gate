// Package app provides the caddygate application to register & authorize via
// passkeys.
package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/daaku/serr"
	"github.com/daaku/sookie"
	"github.com/davecgh/go-spew/spew"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	atomicfile "github.com/natefinch/atomic"
	qrsvg "github.com/wamuir/svg-qr-code"
	g "maragu.dev/gomponents"
	h "maragu.dev/gomponents/html"
)

var (
	dump = spew.Dump
	_    = dump
)

const tagAdmin = "admin"

type httpError http.HandlerFunc

func (he httpError) Error() string {
	return "user error"
}

func maxAge(d time.Duration) int {
	return int(d.Seconds())
}

// RelyingParty defines the WebAuthn Relying Party.
type RelyingParty struct {
	ID          string   `json:"id,omitempty"`
	DisplayName string   `json:"displayName,omitempty"`
	Origins     []string `json:"origins,omitempty" caddydecl:"origin"`
}

// Config is shared by guards and the sign-in server. It holds everything
// needed to check a session, and nothing that is only needed to create one.
// This is typically instantiated by the gate global option.
type Config struct {
	CookieDomain     string            `json:"cookieDomain,omitempty"`
	CookiePath       string            `json:"cookiePath,omitempty"`
	CookieNamePrefix string            `json:"cookieNamePrefix,omitempty"`
	CookieTTL        time.Duration     `json:"cookieTTL,omitempty"`
	PublicKey        ed25519.PublicKey `json:"publicKey,omitempty"`
	SignInURL        string            `json:"signInURL,omitempty"`
	Users            Users             `json:"users,omitempty"`
}

// ServeConfig is only needed where sign-in is served. This is typically
// instantiated by the GateServe caddyfile directive.
type ServeConfig struct {
	// PrivateKey is the 32 byte ed25519 seed, which signs sessions. It is only
	// needed here, guards verify sessions with the PublicKey in Config.
	PrivateKey  []byte        `json:"privateKey,omitempty"`
	DataDir     string        `json:"dataDir,omitempty"`
	InviteTTL   time.Duration `json:"inviteTTL,omitempty"`
	AuthBaseURL string        `json:"authBaseURL,omitempty"`
	DefaultNext string        `json:"defaultNext,omitempty"`
	RP          RelyingParty  `json:"rp"`
}

// User defined in the Caddyfile.
type User struct {
	ID   string   `json:"id,omitempty"`
	Name string   `json:"name,omitempty"`
	Tags []string `json:"tags,omitempty"`
}

type Users []User

func (a *Users) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		segment := d.NextSegment()
		var u User
		for i, token := range segment {
			switch i {
			case 0:
				u.ID = token.Text
			case 1:
				u.Name = token.Text
			default:
				u.Tags = append(u.Tags, token.Text)
			}
		}
		*a = append(*a, u)
	}
	return nil
}

// UserCredential stored in the keys.json file in the data directory.
type UserCredential struct {
	UserID     string              `json:"userID"`
	Credential webauthn.Credential `json:"credential"`
}

// waUser implements webauthn.User.
type waUser struct {
	user        User
	credentials []webauthn.Credential
}

func (u waUser) WebAuthnID() []byte                         { return []byte(u.user.ID) }
func (u waUser) WebAuthnName() string                       { return u.user.ID }
func (u waUser) WebAuthnDisplayName() string                { return u.user.Name }
func (u waUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// IsNotSignedInError returns true if the error indicates somehow that the user
// is not signed in.
func IsNotSignedInError(err error) bool {
	return errors.Is(err, http.ErrNoCookie) ||
		errors.Is(err, ErrSessionExpired) ||
		errors.Is(err, ErrUserNotFound) ||
		errors.Is(err, ErrInvalidCookie)
}

// ErrUserNotFound indicates user was not found.
var ErrUserNotFound = errors.New("user not found")

// ErrInvalidCookie indicates the auth cookie was present but could not be
// verified, for example because the key was rotated.
var ErrInvalidCookie = errors.New("invalid auth cookie")

// ErrSessionExpired indicates the auth cookie was valid, but has expired.
var ErrSessionExpired = errors.New("session expired")

// sessionContext is prepended to signed sessions, so the signature can't be
// confused with one the key may make for some other purpose.
const sessionContext = "caddy-gate session\x00"

func sessionMessage(expires []byte, userID string) []byte {
	return slices.Concat([]byte(sessionContext), expires, []byte(userID))
}

// SignSession returns the auth cookie value for the user, which is the
// signature, followed by the expiry and the user ID.
func SignSession(key ed25519.PrivateKey, expires time.Time, userID string) string {
	exp := binary.BigEndian.AppendUint64(nil, uint64(expires.Unix()))
	sig := ed25519.Sign(key, sessionMessage(exp, userID))
	return base64.RawURLEncoding.EncodeToString(slices.Concat(sig, exp, []byte(userID)))
}

// VerifySession returns the user ID from an auth cookie value created by
// SignSession.
func VerifySession(key ed25519.PublicKey, raw string) (string, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return "", fmt.Errorf("invalid session encoding: %w", err)
	}
	if len(decoded) < ed25519.SignatureSize+8 {
		return "", errors.New("session too short")
	}
	sig, exp, userID := decoded[:ed25519.SignatureSize],
		decoded[ed25519.SignatureSize:ed25519.SignatureSize+8],
		string(decoded[ed25519.SignatureSize+8:])
	if !ed25519.Verify(key, sessionMessage(exp, userID), sig) {
		return "", errors.New("invalid session signature")
	}
	if time.Now().Unix() > int64(binary.BigEndian.Uint64(exp)) {
		return "", ErrSessionExpired
	}
	return userID, nil
}

// keyStores holds the keyStore for each keys.json path. Every App with the same
// data_dir in this process shares one, as with related origins, so each sees
// the keys the others register, and writes never drop them.
var keyStores struct {
	lock   sync.Mutex
	byPath map[string]*keyStore
}

// sharedKeyStore returns the keyStore for the path, which is created on first
// use. It is (re)loaded from the file, so a Caddy reload picks up edits to it.
func sharedKeyStore(path string) (*keyStore, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, serr.Wrap(err)
	}
	keyStores.lock.Lock()
	defer keyStores.lock.Unlock()
	s := keyStores.byPath[abs]
	if s == nil {
		s = &keyStore{path: abs}
	}
	if err := s.Reload(); err != nil {
		return nil, err
	}
	if keyStores.byPath == nil {
		keyStores.byPath = map[string]*keyStore{}
	}
	keyStores.byPath[abs] = s
	return s, nil
}

type keyStore struct {
	path string
	lock sync.RWMutex
	keys atomic.Pointer[[]UserCredential]
}

func (s *keyStore) All() []UserCredential {
	return *s.keys.Load()
}

var errCredentialExists = errors.New("credential already registered")

func (s *keyStore) RegisterCredential(user User, credential *webauthn.Credential) error {
	// Serialize writers so the file is always written with the latest keys,
	// and only publish the new keys once they have been persisted.
	s.lock.Lock()
	defer s.lock.Unlock()

	keys := *s.keys.Load()
	for _, uc := range keys {
		if bytes.Equal(uc.Credential.ID, credential.ID) {
			return serr.Errorf("%w", errCredentialExists)
		}
	}

	newKeys := append(slices.Clone(keys), UserCredential{
		UserID:     user.ID,
		Credential: *credential,
	})

	jsonB, err := json.MarshalIndent(newKeys, "", "  ")
	if err != nil {
		return serr.Wrap(err)
	}

	dir := filepath.Dir(s.path)
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return serr.Wrap(err)
		}
	}
	if err := atomicfile.WriteFile(s.path, bytes.NewReader(jsonB)); err != nil {
		return serr.Wrap(err)
	}
	s.keys.Store(&newKeys)
	return nil
}

func (s *keyStore) WaUser(u User) waUser {
	wu := waUser{user: u}
	for _, uc := range s.All() {
		if uc.UserID == u.ID {
			wu.credentials = append(wu.credentials, uc.Credential)
		}
	}
	return wu
}

func (s *keyStore) Reload() error {
	jsonB, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			jsonB = []byte(`[]`)
		} else {
			return serr.Wrap(err)
		}
	}
	var keys []UserCredential
	if err := json.Unmarshal(jsonB, &keys); err != nil {
		return serr.Wrap(err)
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	s.keys.Store(&keys)
	return nil
}

type invite struct {
	ID        string
	UserID    string
	ExpiresAt time.Time
}

func (i *invite) expired() bool {
	return i.ExpiresAt.Before(time.Now())
}

func genRandomID() string {
	var id [16]byte
	rand.Read(id[:])
	return base64.RawURLEncoding.EncodeToString(id[:])
}

// ceremonyTTL is how long a WebAuthn registration or sign-in ceremony may take.
const ceremonyTTL = time.Minute * 10

// challengeStore remembers the WebAuthn challenges that have completed a
// ceremony. The session data lives in a cookie, so without this a captured
// cookie and response pair could be replayed until the cookie expires.
type challengeStore struct {
	lock  sync.Mutex
	spent map[string]time.Time // challenge => when it can be forgotten
}

var errChallengeSpent = errors.New("challenge already used")

// Spend marks the challenge used, failing if it already was.
func (s *challengeStore) Spend(challenge string) error {
	s.lock.Lock()
	defer s.lock.Unlock()
	now := time.Now()
	for c, forgetAt := range s.spent {
		if forgetAt.Before(now) {
			delete(s.spent, c)
		}
	}
	if _, found := s.spent[challenge]; found {
		return serr.Wrap(errChallengeSpent)
	}
	if s.spent == nil {
		s.spent = map[string]time.Time{}
	}
	// the session cookie, and so the challenge, is valid for at most this long
	s.spent[challenge] = now.Add(ceremonyTTL)
	return nil
}

type inviteStore struct {
	ttl     time.Duration
	invites map[string]*invite
	lock    sync.RWMutex
}

var errInviteNotFound = errors.New("invite not found")

func (s *inviteStore) Get(inviteID string) (*invite, error) {
	s.lock.RLock()
	defer s.lock.RUnlock()
	i, found := s.invites[inviteID]
	if !found {
		return nil, serr.Errorf("%w %q", errInviteNotFound, inviteID)
	}
	return i, nil
}

func (s *inviteStore) Create(i *invite) error {
	s.lock.Lock()
	defer s.lock.Unlock()
	if i.ID == "" {
		i.ID = genRandomID()
	}
	if i.ExpiresAt.IsZero() {
		i.ExpiresAt = time.Now().Add(s.ttl)
	}
	if _, found := s.invites[i.ID]; found {
		return serr.Errorf("invite with id %q already exists", i.ID)
	}
	if s.invites == nil {
		s.invites = map[string]*invite{}
	}
	s.invites[i.ID] = i
	return nil
}

// Take removes and returns the invite, failing if it doesn't exist or has
// expired. Only one caller can successfully take a given invite.
func (s *inviteStore) Take(inviteID string) (*invite, error) {
	s.lock.Lock()
	defer s.lock.Unlock()
	i, found := s.invites[inviteID]
	if !found || i.expired() {
		return nil, serr.Errorf("%w %q", errInviteNotFound, inviteID)
	}
	delete(s.invites, inviteID)
	return i, nil
}

// Verifier checks the sessions created by the sign-in server. It only needs
// the shared Config, so guards can run on machines that don't serve sign-in.
type Verifier struct {
	config Config

	registerCookieName string
	signInCookieName   string
	authCookieName     string
}

// NewVerifier validates the config, sets defaults and returns a functional
// Verifier.
func NewVerifier(c Config) (*Verifier, error) {
	if c.CookieDomain == "" {
		return nil, serr.Errorf("must specify cookie_domain in config")
	}
	if c.SignInURL == "" {
		return nil, serr.Errorf("must specify sign_in_url in config")
	}
	if c.CookiePath == "" {
		c.CookiePath = "/"
	}
	if c.CookieTTL == 0 {
		c.CookieTTL = time.Hour * 24 * 30
	}
	if c.CookieNamePrefix == "" {
		c.CookieNamePrefix = "gate-"
	}
	if len(c.PublicKey) != ed25519.PublicKeySize {
		return nil, serr.Errorf("must provide a public_key of length %d", ed25519.PublicKeySize)
	}
	if len(c.Users) == 0 {
		return nil, serr.Errorf("must configure some users")
	}
	return &Verifier{
		config:             c,
		registerCookieName: c.CookieNamePrefix + "r",
		signInCookieName:   c.CookieNamePrefix + "l",
		authCookieName:     c.CookieNamePrefix + "a",
	}, nil
}

// SignInURL returns where to send users to sign in.
func (a *Verifier) SignInURL() string {
	return a.config.SignInURL
}

// App provides the HTTP UI for caddygate.
type App struct {
	verifier *Verifier
	serve    ServeConfig

	sessionKey           ed25519.PrivateKey
	registerCookieSecret []byte
	signInCookieSecret   []byte

	wa         *webauthn.WebAuthn
	keys       *keyStore
	invites    inviteStore
	challenges challengeStore
	handler    http.HandlerFunc
}

// Verifier returns the Verifier for the sessions this App creates.
func (a *App) Verifier() *Verifier {
	return a.verifier
}

func hkdfExpand(key []byte, info string) []byte {
	derived, err := hkdf.Expand(sha256.New, key, info, 32)
	if err != nil {
		panic(err)
	}
	return derived
}

func secureHandler(h http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cross-Origin-Embedder-Policy", "require-corp")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-site")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "deny")
		w.Header().Set("X-Permitted-Cross-Domain-Policies", "none")
		h.ServeHTTP(w, r)
	}
}

// urlOrigin returns the scheme and host of the URL, or "" if it has neither.
func urlOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// NewApp validates the configs, sets defaults and returns a functional App.
// The relying party and the shared config default from each other, since they
// are almost always the same domain and origin. The public key defaults from
// the private key.
func NewApp(c Config, s ServeConfig) (*App, error) {
	if len(s.PrivateKey) != ed25519.SeedSize {
		return nil, serr.Errorf("must provide a private_key of length %d", ed25519.SeedSize)
	}
	sessionKey := ed25519.NewKeyFromSeed(s.PrivateKey)
	publicKey := sessionKey.Public().(ed25519.PublicKey)
	if c.PublicKey == nil {
		c.PublicKey = publicKey
	} else if !publicKey.Equal(c.PublicKey) {
		return nil, serr.Errorf("public_key does not match private_key")
	}
	if s.RP.ID == "" {
		s.RP.ID = strings.TrimPrefix(c.CookieDomain, ".")
	}
	if len(s.RP.Origins) == 0 {
		if origin := urlOrigin(c.SignInURL); origin != "" {
			s.RP.Origins = []string{origin}
		}
	}
	if c.CookieDomain == "" {
		c.CookieDomain = s.RP.ID
	}
	if c.SignInURL == "" && len(s.RP.Origins) > 0 {
		c.SignInURL = s.RP.Origins[0]
	}

	wa, err := webauthn.New(&webauthn.Config{
		RPID:          s.RP.ID,
		RPDisplayName: s.RP.DisplayName,
		RPOrigins:     s.RP.Origins,
		// Passkeys are the only factor, so require the authenticator to verify
		// the user (PIN, biometric) and not just their presence (a tap). This
		// applies to both registration and sign-in ceremonies.
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationRequired,
		},
		// Some authenticators (password managers, platform passkey providers)
		// return extension outputs like "prf" without being asked. We request
		// no extensions and never read their outputs, so ignore them rather
		// than failing the ceremony.
		ExtensionsUnsolicitedOutputPolicy: protocol.UnsolicitedOutputPolicyIgnore,
	})
	if err != nil {
		return nil, serr.Wrap(err)
	}

	if s.DataDir == "" {
		return nil, serr.Errorf("must specify DataDir in config")
	}
	if s.AuthBaseURL == "" {
		s.AuthBaseURL = s.RP.Origins[0]
	}
	if s.DefaultNext == "" {
		s.DefaultNext = "/"
	}
	if s.InviteTTL == 0 {
		s.InviteTTL = time.Hour
	}

	v, err := NewVerifier(c)
	if err != nil {
		return nil, err
	}

	a := &App{
		verifier:             v,
		serve:                s,
		wa:                   wa,
		sessionKey:           sessionKey,
		registerCookieSecret: hkdfExpand(s.PrivateKey, "registerCookie"),
		signInCookieSecret:   hkdfExpand(s.PrivateKey, "signInCookie"),
	}
	a.invites.ttl = a.serve.InviteTTL

	if a.keys, err = sharedKeyStore(filepath.Join(s.DataDir, "keys.json")); err != nil {
		return nil, err
	}

	if len(a.keys.All()) == 0 {
		for _, u := range a.verifier.config.Users {
			if slices.Contains(u.Tags, tagAdmin) {
				i := &invite{UserID: u.ID}
				if err := a.invites.Create(i); err != nil {
					return nil, err
				}
				log.Println("Created initial invite:", a.inviteURL(i))
				break
			}
		}
	}

	var m http.Handler = a.mux()
	m = http.NewCrossOriginProtection().Handler(m)
	m = secureHandler(m)
	a.handler = m.ServeHTTP

	return a, nil
}

func (a *App) registerCookie() http.Cookie {
	return http.Cookie{
		Name:     a.verifier.registerCookieName,
		Path:     a.verifier.config.CookiePath,
		Domain:   a.verifier.config.CookieDomain,
		MaxAge:   maxAge(ceremonyTTL),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

func (a *App) signInCookie() http.Cookie {
	return http.Cookie{
		Name:     a.verifier.signInCookieName,
		Path:     a.verifier.config.CookiePath,
		Domain:   a.verifier.config.CookieDomain,
		MaxAge:   maxAge(ceremonyTTL),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

// setAuthCookie signs the user in.
func (a *App) setAuthCookie(w http.ResponseWriter, userID string) {
	c := a.verifier.authCookie()
	c.Value = SignSession(a.sessionKey, time.Now().Add(a.verifier.config.CookieTTL), userID)
	http.SetCookie(w, &c)
}

func (a *Verifier) authCookie() http.Cookie {
	return http.Cookie{
		Name:     a.authCookieName,
		Path:     a.config.CookiePath,
		Domain:   a.config.CookieDomain,
		MaxAge:   maxAge(a.config.CookieTTL),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

func (a *Verifier) userByID(id string) (User, error) {
	for _, user := range a.config.Users {
		if user.ID == id {
			return user, nil
		}
	}
	return User{}, serr.Errorf("invalid user id %q: %w", id, ErrUserNotFound)
}

func (a *App) discoverUser(rawID, userHandle []byte) (webauthn.User, error) {
	expectedID := string(userHandle)
	user, err := a.verifier.userByID(expectedID)
	if err != nil {
		return nil, err
	}
	return a.keys.WaUser(user), nil
}

func (a *App) wrap(f func(http.ResponseWriter, *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := f(w, r); err != nil {
			if he, ok := errors.AsType[httpError](err); ok {
				he(w, r)
			} else {
				fmt.Fprintf(os.Stderr, "%+v", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}
	}
}

// CurrentUser returns the current logged in User.
// Use IsNotSignedInError to check if the error indicates no signed in User.
// Errors will trigger clearing the cookie.
func (a *Verifier) CurrentUser(w http.ResponseWriter, r *http.Request) (User, error) {
	cookie, err := r.Cookie(a.authCookieName)
	if err != nil {
		return User{}, serr.Wrap(err)
	}
	userID, err := VerifySession(a.config.PublicKey, cookie.Value)
	if err != nil {
		sookie.Del(w, r, a.authCookie()) // clear faulty cookies
		if errors.Is(err, ErrSessionExpired) {
			return User{}, serr.Wrap(err)
		}
		return User{}, serr.Errorf("%w: %w", ErrInvalidCookie, err)
	}
	user, err := a.userByID(userID)
	if err != nil {
		sookie.Del(w, r, a.authCookie()) // user was removed from the config
		return User{}, err
	}
	return user, nil
}

// StripCookies removes the gate cookies from the request. The guard uses this
// before passing the request upstream, so the protected backends never see the
// auth cookie, which would otherwise let them impersonate the user on every
// other guarded site.
func (a *Verifier) StripCookies(r *http.Request) {
	lines := r.Header.Values("Cookie")
	if len(lines) == 0 {
		return
	}
	var kept []string
	for _, line := range lines {
		for part := range strings.SplitSeq(line, ";") {
			part = strings.TrimSpace(part)
			name, _, _ := strings.Cut(part, "=")
			switch strings.TrimSpace(name) {
			case a.authCookieName, a.signInCookieName, a.registerCookieName:
				continue
			}
			if part != "" {
				kept = append(kept, part)
			}
		}
	}
	r.Header.Del("Cookie")
	if len(kept) > 0 {
		r.Header.Set("Cookie", strings.Join(kept, "; "))
	}
}

// isAllowedNext checks the next parameter in the sign-in flow. Guards can't
// sign it, since they don't have the private key, so only https URLs on the
// cookie domain are accepted, since those are the only places the auth cookie
// works.
func (a *Verifier) isAllowedNext(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	domain := strings.ToLower(strings.TrimPrefix(a.config.CookieDomain, "."))
	return host == domain || strings.HasSuffix(host, "."+domain)
}

const pInvite = "/invite"

// returns the user from the invite
func (a *App) inviteUser(r *http.Request) (*invite, waUser, error) {
	inviteID := r.PathValue("invite")
	invite, err := a.invites.Get(inviteID)
	if errors.Is(err, errInviteNotFound) || invite != nil && invite.expired() {
		return nil, waUser{}, a.inviteNotFound()
	}
	if err != nil {
		return nil, waUser{}, err
	}
	user, err := a.verifier.userByID(invite.UserID)
	if err != nil {
		return nil, waUser{}, err
	}
	return invite, a.keys.WaUser(user), nil
}

func (a *App) inviteNotFound() error {
	return httpError(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		a.pageError("Not Found", g.Text("No valid invite found.")).Render(w)
	})
}

func (a *App) inviteURL(i *invite) string {
	return fmt.Sprintf("%s/register/%s", a.serve.AuthBaseURL, i.ID)
}

const inputUserID = "userID"

func (a *App) invitePost(w http.ResponseWriter, r *http.Request) error {
	user, err := a.validatePasskeyLogin(w, r)
	if err != nil {
		return httpError(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			a.pageError("Verification Failed", g.Text("Passkey verification failed.")).Render(w)
		})
	}

	if !slices.Contains(user.Tags, tagAdmin) {
		return serr.Errorf("only admins can create invites")
	}

	invitee, err := a.verifier.userByID(r.FormValue(inputUserID))
	if err != nil {
		return httpError(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			a.pageError("Unknown User", g.Text("No such user to invite.")).Render(w)
		})
	}

	i := &invite{UserID: invitee.ID}
	if err := a.invites.Create(i); err != nil {
		return err
	}

	inviteURL := a.inviteURL(i)
	text := fmt.Sprintf("Register key for %s\n\nGo here: ", i.UserID)
	shareJSON, err := json.Marshal(struct {
		URL   string `json:"url"`
		Title string `json:"title"`
		Text  string `json:"text"`
	}{
		URL:   inviteURL,
		Title: text,
		Text:  text,
	})
	if err != nil {
		return serr.Wrap(err)
	}
	svg, err := qrsvg.New(inviteURL)
	if err != nil {
		return serr.Wrap(err)
	}
	svg.Blocksize = 6
	svg.Borderwidth = 2
	return serr.Wrap(a.pageStd("Invite Created",
		g.Group{
			h.H1(g.Text("Invite Created")),
			expiresIn(i.ExpiresAt),
			h.Div(
				h.Button(h.Data("clip", inviteURL), g.Text("Copy URL")),
				g.Text(" "),
				h.Button(h.Data("share", string(shareJSON)), g.Text("Share Invite"))),
			g.Raw(svg.String()),
		},
	).Render(w))
}

var expiredText = g.Text("EXPIRED")

func expiresIn(at time.Time) g.Node {
	inner := expiredText
	if time.Now().Before(at) {
		inner = g.Group{
			g.Text("expires "),
			h.Span(h.Data("rel-time", ""), g.Text(at.Format(time.RFC3339))),
		}
	}
	return h.Span(h.Class("expires-in"), inner)
}

const pPkCreate = "/pk-create"

func (a *App) registerGet(w http.ResponseWriter, r *http.Request) error {
	invite, user, err := a.inviteUser(r)
	if err != nil {
		return err
	}

	pkCreateURL := fmt.Sprintf("%s/%s", pPkCreate, invite.ID)
	a.pageStd("Add Key",
		g.Group{
			h.H1(g.Textf("Welcome, %s", user.user.Name)),
			expiresIn(invite.ExpiresAt),
			h.Button(h.Data("pk-create", pkCreateURL), g.Text("Register")),
		}).Render(w)
	return nil
}

func (a *App) pkCreateGet(w http.ResponseWriter, r *http.Request) error {
	_, user, err := a.inviteUser(r)
	if err != nil {
		return err
	}

	options, sessionData, err := a.wa.BeginRegistration(user,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExclusions(webauthn.Credentials(user.credentials).CredentialDescriptors()),
	)
	if err != nil {
		return serr.Wrap(err)
	}

	sookie.Set(a.registerCookieSecret, w, sessionData, a.registerCookie())
	return serr.Wrap(json.NewEncoder(w).Encode(options))
}

const inputJSON = "json"

func (a *App) pkCreatePost(w http.ResponseWriter, r *http.Request) error {
	invite, user, err := a.inviteUser(r)
	if err != nil {
		return err
	}

	sessionData, err := sookie.Get[webauthn.SessionData](
		a.registerCookieSecret, r, a.verifier.registerCookieName)
	if err != nil {
		sookie.Del(w, r, a.registerCookie()) // clear faulty cookies
		return serr.Wrap(err)
	}

	parsedResponse, err := protocol.ParseCredentialCreationResponseBytes(
		[]byte(r.FormValue(inputJSON)),
	)
	if err != nil {
		return serr.Wrap(err)
	}

	credential, err := a.wa.CreateCredential(
		user, sessionData, parsedResponse)
	if err != nil {
		return serr.Wrap(err)
	}
	if err := a.challenges.Spend(sessionData.Challenge); err != nil {
		return err
	}
	sookie.Del(w, r, a.registerCookie())

	// Consume the invite before storing the credential, so concurrent requests
	// using the same invite can't each register a key.
	if _, err := a.invites.Take(invite.ID); err != nil {
		return a.inviteNotFound()
	}

	if err := a.keys.RegisterCredential(user.user, credential); err != nil {
		return err
	}

	a.setAuthCookie(w, user.user.ID)

	http.Redirect(w, r, a.serve.DefaultNext, http.StatusSeeOther)
	return nil
}

const pPkGet = "/pk-get"

func (a *App) validatePasskeyLogin(w http.ResponseWriter, r *http.Request) (User, error) {
	sessionData, err := sookie.Get[webauthn.SessionData](
		a.signInCookieSecret, r, a.verifier.signInCookieName)
	if err != nil {
		sookie.Del(w, r, a.signInCookie()) // clear faulty cookies
		return User{}, serr.Wrap(err)
	}

	parsedResponse, err := protocol.ParseCredentialRequestResponseBytes(
		[]byte(r.FormValue(inputJSON)))
	if err != nil {
		return User{}, serr.Wrap(err)
	}

	user, _, err := a.wa.ValidatePasskeyLogin(a.discoverUser, sessionData, parsedResponse)
	if err != nil {
		return User{}, serr.Wrap(err)
	}
	if err := a.challenges.Spend(sessionData.Challenge); err != nil {
		return User{}, err
	}
	sookie.Del(w, r, a.signInCookie())
	return user.(waUser).user, nil
}

func (a *App) signInGet(w http.ResponseWriter, r *http.Request) error {
	credentialAssertion, sessionData, err := a.wa.BeginDiscoverableLogin()
	if err != nil {
		return serr.Wrap(err)
	}
	if err := sookie.Set(a.signInCookieSecret, w, sessionData, a.signInCookie()); err != nil {
		return serr.Wrap(err)
	}
	return serr.Wrap(json.NewEncoder(w).Encode(credentialAssertion))
}

const inputNext = "next"

func (a *App) signInPost(w http.ResponseWriter, r *http.Request) error {
	user, err := a.validatePasskeyLogin(w, r)
	if err != nil {
		return err
	}

	a.setAuthCookie(w, user.ID)

	nextURL := a.serve.DefaultNext
	if givenNext := r.FormValue(inputNext); givenNext != "" {
		if a.verifier.isAllowedNext(givenNext) {
			nextURL = givenNext
		} else {
			log.Printf("next url not allowed: %q", givenNext)
		}
	}

	http.Redirect(w, r, nextURL, http.StatusSeeOther)
	return nil
}

const pSignOut = "/sign-out"

func (a *App) signOutPost(w http.ResponseWriter, r *http.Request) error {
	sookie.Del(w, r, a.verifier.authCookie())
	http.Redirect(w, r, "/", http.StatusSeeOther)
	return nil
}

func (a *App) home(w http.ResponseWriter, r *http.Request) error {
	user, err := a.verifier.CurrentUser(w, r)
	if err != nil {
		if !IsNotSignedInError(err) {
			log.Println(err)
		}
		return serr.Wrap(a.pageStd("Sign In",
			h.Form(h.Action(pPkGet),
				h.Method(http.MethodPost),
				h.Input(h.Type("hidden"), h.Name(inputNext), h.Value(r.FormValue("next"))),
				h.Input(h.Type("hidden"), h.Name(inputJSON)),
				h.Input(h.Data("pk-get", pPkGet), h.Type("submit"), h.Value("Sign In")),
			),
		).Render(w))
	} else {
		var inviteForm g.Node
		if slices.Contains(user.Tags, tagAdmin) {
			inviteForm = h.Form(h.Class("invite"), h.Action(pInvite),
				h.Method(http.MethodPost),
				h.H3(g.Text("Create Invite")),
				h.Select(h.Name(inputUserID),
					g.Map(a.verifier.config.Users, func(u User) g.Node {
						return h.Option(h.Value(u.ID), g.Text(u.Name))
					})),
				h.Input(h.Type("hidden"), h.Name(inputJSON)),
				h.Input(h.Data("pk-get", pPkGet), h.Type("submit"), h.Value("Create")),
			)
		}
		return serr.Wrap(a.pageStd("Welcome back",
			g.Group{
				h.H1(g.Textf("Welcome back, %s.", user.Name)),
				h.Form(h.Action(pSignOut), h.Method(http.MethodPost),
					h.Button(g.Text("Sign Out"))),
				inviteForm,
			},
		).Render(w))
	}
}

func (a *App) notFound(w http.ResponseWriter, r *http.Request) error {
	w.WriteHeader(http.StatusNotFound)
	a.pageError("Not Found", g.Text("Not Found")).Render(w)
	return nil
}

func (a *App) mux() *http.ServeMux {
	var m http.ServeMux
	m.Handle("POST "+pInvite, a.wrap(a.invitePost))
	m.Handle("GET /register/{invite}", a.wrap(a.registerGet))
	m.Handle("GET "+pPkCreate+"/{invite}", a.wrap(a.pkCreateGet))
	m.Handle("POST "+pPkCreate+"/{invite}", a.wrap(a.pkCreatePost))
	m.Handle("GET "+pPkGet, a.wrap(a.signInGet))
	m.Handle("POST "+pPkGet, a.wrap(a.signInPost))
	m.Handle("POST "+pSignOut, a.wrap(a.signOutPost))
	m.Handle("GET /{$}", a.wrap(a.home))
	m.Handle("/", a.wrap(a.notFound))
	return &m
}

func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.handler(w, r)
}

//go:embed app.js
var appJS string

//go:embed app.css
var appCSS string

//go:embed icon-error.svg
var iconError string

func (a *App) pageStd(title string, body g.Node) g.Node {
	return h.Doctype(
		h.HTML(h.Lang("en"),
			h.Head(
				h.Meta(h.Charset("utf-8")),
				h.Meta(h.Name("viewport"), h.Content("width=device-width, initial-scale=1")),
				h.TitleEl(g.Text(title)),
				h.StyleEl(g.Raw(appCSS))),
			h.Body(
				body,
				h.Script(g.Raw(appJS)),
			)))
}

func (a *App) pageError(title string, body g.Node) g.Node {
	return a.pageStd(title,
		h.Div(h.Class("error"),
			h.SVG(g.Attr("viewBox", "0 0 24 24"), g.Raw(iconError)),
			h.Div(body),
		))
}
