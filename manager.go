package betterauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.laravel.com/routing"
	"go.laravel.com/web"
	"golang.org/x/crypto/bcrypt"
)

const (
	// DefaultSessionTTL is Better Auth's 7-day default session lifetime.
	DefaultSessionTTL = 7 * 24 * time.Hour
	// DefaultSessionUpdateAge is Better Auth's 1-day sliding refresh threshold.
	DefaultSessionUpdateAge = 24 * time.Hour
	// DefaultVerificationTokenTTL is the default 1-hour verification/reset token lifetime.
	DefaultVerificationTokenTTL = time.Hour
	// DefaultImpersonationTTL is the default 1-hour admin impersonation session lifetime.
	DefaultImpersonationTTL = time.Hour
	// DefaultVerificationCooldown is the per-email minimum delay between verification emails.
	DefaultVerificationCooldown = 60 * time.Second
	// DefaultVerificationMaxPerHour is the rolling per-email hourly cap for verification emails.
	DefaultVerificationMaxPerHour = 5
	// DefaultBasePath is Better Auth's default HTTP mount prefix.
	DefaultBasePath = "/api/auth"
)

// AuthError represents a structured Better Auth HTTP error payload (`{code, message}`).
type AuthError struct {
	Status  int
	Code    string
	Message string
}

func (e *AuthError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return e.Code
}

var (
	ErrUnauthorized       = &AuthError{Status: http.StatusUnauthorized, Code: "UNAUTHORIZED", Message: "Authentication required"}
	ErrForbidden          = &AuthError{Status: http.StatusForbidden, Code: "FORBIDDEN", Message: "Forbidden"}
	ErrInvalidCredentials = &AuthError{Status: http.StatusUnauthorized, Code: "INVALID_EMAIL_OR_PASSWORD", Message: "Invalid email or password"}
	ErrEmailNotVerified   = &AuthError{Status: http.StatusForbidden, Code: "EMAIL_NOT_VERIFIED", Message: "Email not verified"}
	ErrUserBanned         = &AuthError{Status: http.StatusForbidden, Code: "BANNED_USER", Message: "User is banned"}
	ErrAPIKeyRateLimited  = &AuthError{Status: http.StatusTooManyRequests, Code: "RATE_LIMITED", Message: "API key rate limit exceeded"}
	ErrEmailNotConfigured = errors.New("betterauth: transactional email sender is not configured")
)

// EmailMessage describes an outbound auth email passed to MailSender.
type EmailMessage struct {
	Kind           string // "verification", "password_reset", "change_email"
	To             string
	Subject        string
	HTML           string
	Text           string
	ActionURL      string
	Token          string
	IdempotencyKey string
}

// MailSender delivers transactional auth emails. Returning a non-nil error triggers
// atomic rollback of verification tokens, resend quota, or newly signed-up users.
type MailSender func(ctx context.Context, msg EmailMessage) error

// OAuthProfile is the normalized identity returned by an OAuth2 provider exchange.
type OAuthProfile struct {
	AccountID     string
	Email         string
	EmailVerified bool
	Name          string
	Username      string
	AvatarURL     string
	AccessToken   string
	RefreshToken  string
	IDToken       string
	Scope         string
}

// OAuthProviderConfig configures a social OAuth2 provider (e.g. "github", "google").
type OAuthProviderConfig struct {
	ClientID     string
	ClientSecret string
	Scopes       []string
	AuthURL      string
	TokenURL     string
	UserInfoURL  string
	EmailsURL    string
	// ExchangeFunc optionally overrides the built-in OAuth code exchange and userinfo fetch.
	ExchangeFunc func(ctx context.Context, code, redirectURI string) (OAuthProfile, error)
}

// OAuthTokenLinkInput is passed to OAuthScopePreserver when updating an existing
// OAuth account so applications can prevent narrower logins from downgrading a
// higher-privilege token (e.g. preserving a seller's `repo`-scoped GitHub token).
type OAuthTokenLinkInput struct {
	Provider      string
	UserID        string
	AccountID     string
	Existing      *Account
	IncomingToken string
	IncomingScope string
	Incoming      OAuthProfile
}

// OAuthTokenLinkDecision specifies the token and scope to persist after running
// OAuthScopePreserver.
type OAuthTokenLinkDecision struct {
	AccessToken  string
	RefreshToken string
	IDToken      string
	Scope        string
	Preserved    bool
}

// OAuthScopePreserver optionally inspects an incoming OAuth login/link against
// an existing stored account and decides which token and scopes to retain.
type OAuthScopePreserver func(ctx context.Context, in OAuthTokenLinkInput) (OAuthTokenLinkDecision, error)

// ResendQuotaStatus describes per-email verification resend cooldown and hourly quota state.
type ResendQuotaStatus struct {
	CanResend       bool    `json:"canResend"`
	CanResendAt     *string `json:"canResendAt"`
	MaxPerHour      int     `json:"maxPerHour"`
	SendsInLastHour int     `json:"sendsInLastHour"`
}

// ManagerConfig configures the reusable Better Auth HTTP Manager.
type ManagerConfig struct {
	// AppURL is the canonical absolute origin (e.g. "https://app.example.com").
	// Used to guarantee all password-reset, verification, and OAuth URLs are absolute.
	AppURL string
	// BasePath is the HTTP mount path prefix (defaults to "/api/auth").
	BasePath string
	// BrandName is used in default email templates (defaults to "App").
	BrandName string
	// Secret signs Better Auth session, OAuth state, and admin backup cookies.
	Secret string
	// CookiePrefix defaults to DefaultCookiePrefix ("better-auth").
	CookiePrefix string
	// SecureCookies forces __Secure- prefix and Secure=true on session cookies.
	SecureCookies bool
	// TrustedOrigins lists extra allowed Origin/callbackURL hosts (supports "*" wildcards).
	TrustedOrigins []string

	// DisableSignUp blocks new user registration on sign-up/email and OAuth sign-up.
	DisableSignUp bool
	// DisableEmailPassword disables email/password sign-up and sign-in endpoints.
	DisableEmailPassword bool
	// RequireEmailVerification blocks sign-in and skips auto-sign-in until email is verified.
	RequireEmailVerification bool
	// AutoSignInAfterVerification creates a session immediately after /verify-email succeeds.
	AutoSignInAfterVerification bool
	// EnableChangeEmail enables POST /change-email and GET /verify-change-email.
	EnableChangeEmail bool
	// DisableOriginCheck skips Origin CSRF checks on mutating requests (not recommended for prod).
	DisableOriginCheck bool

	// SessionTTL defaults to 7 days.
	SessionTTL time.Duration
	// SessionUpdateAge defaults to 24 hours (sliding refresh window).
	SessionUpdateAge time.Duration
	// VerificationTokenTTL defaults to 1 hour.
	VerificationTokenTTL time.Duration
	// ResetPasswordTokenTTL defaults to 1 hour.
	ResetPasswordTokenTTL time.Duration
	// ChangeEmailTokenTTL defaults to 1 hour.
	ChangeEmailTokenTTL time.Duration
	// ImpersonationTTL defaults to 1 hour.
	ImpersonationTTL time.Duration

	// VerificationCooldown defaults to 60 seconds per email.
	VerificationCooldown time.Duration
	// VerificationMaxPerHour defaults to 5 sends per rolling hour per email.
	VerificationMaxPerHour int

	// EmailVerificationCallbackURL defaults to "/email-verified".
	EmailVerificationCallbackURL string
	// PasswordResetPath defaults to "/reset-password".
	PasswordResetPath string
	// DefaultOAuthCallbackURL defaults to "/".
	DefaultOAuthCallbackURL string

	// APIKeyPrefixes lists accepted Bearer/header API key prefixes (defaults to ["rf_", "zts_"]).
	APIKeyPrefixes []string
	// DefaultAPIKeyPrefix is used when /api-key/create omits prefix (defaults to first APIKeyPrefixes entry or "zts_").
	DefaultAPIKeyPrefix string
	// APIKeyDefaultRateLimitWindowMS defaults to 86400000 (24h).
	APIKeyDefaultRateLimitWindowMS int64
	// APIKeyDefaultRateLimitMax defaults to 1000.
	APIKeyDefaultRateLimitMax int

	// AdminRoles lists roles permitted to invoke /admin/* endpoints (defaults to ["admin", "superadmin"]).
	AdminRoles []string
	// AllowedRoles lists valid roles for /admin/set-role (defaults to ["user", "admin", "superadmin"]).
	AllowedRoles []string
	// BcryptCost is the target bcrypt cost for lazy upgrades (defaults to bcrypt.DefaultCost).
	BcryptCost int
	// UseBcryptForNewPasswords hashes new passwords with bcrypt instead of Better Auth scrypt.
	UseBcryptForNewPasswords bool

	// SendMail delivers verification, password reset, and change-email messages.
	SendMail MailSender
	// UserCreateAfter runs after a new user + account is created. Returning an error triggers
	// FK-safe rollback (deleting account and verification rows before user).
	UserCreateAfter func(ctx context.Context, user *User) error
	// OAuthProviders registers social OAuth2 providers keyed by lowercase provider name ("github", "google", ...).
	OAuthProviders map[string]OAuthProviderConfig
	// OAuthScopePreserver optionally guards against downgrading an existing OAuth account's scopes/token.
	OAuthScopePreserver OAuthScopePreserver

	// HTTPClient is used for outbound OAuth exchanges (defaults to 15s timeout).
	HTTPClient *http.Client
	// Now overrides the clock for deterministic tests.
	Now func() time.Time
}

// Manager implements Better Auth's complete /api/auth/* HTTP surface backed by any Store.
type Manager struct {
	Store Store
	Cfg   ManagerConfig

	resendMu        sync.Mutex
	resendTimes     map[string][]time.Time
	resendNextPrune time.Time
}

// NewManager creates a configured Better Auth HTTP Manager.
// If store is nil, NewMemoryStore() is used.
func NewManager(store Store, cfg ManagerConfig) *Manager {
	if store == nil {
		store = NewMemoryStore()
	}
	cfg.AppURL = strings.TrimRight(strings.TrimSpace(cfg.AppURL), "/")
	if cfg.AppURL == "" {
		cfg.AppURL = "http://localhost:3000"
	}
	cfg.BasePath = strings.TrimRight(strings.TrimSpace(cfg.BasePath), "/")
	if cfg.BasePath == "" {
		cfg.BasePath = DefaultBasePath
	}
	if !strings.HasPrefix(cfg.BasePath, "/") {
		cfg.BasePath = "/" + cfg.BasePath
	}
	if strings.TrimSpace(cfg.BrandName) == "" {
		cfg.BrandName = "App"
	}
	if strings.TrimSpace(cfg.CookiePrefix) == "" {
		cfg.CookiePrefix = DefaultCookiePrefix
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = DefaultSessionTTL
	}
	if cfg.SessionUpdateAge <= 0 {
		cfg.SessionUpdateAge = DefaultSessionUpdateAge
	}
	if cfg.VerificationTokenTTL <= 0 {
		cfg.VerificationTokenTTL = DefaultVerificationTokenTTL
	}
	if cfg.ResetPasswordTokenTTL <= 0 {
		cfg.ResetPasswordTokenTTL = DefaultVerificationTokenTTL
	}
	if cfg.ChangeEmailTokenTTL <= 0 {
		cfg.ChangeEmailTokenTTL = DefaultVerificationTokenTTL
	}
	if cfg.ImpersonationTTL <= 0 {
		cfg.ImpersonationTTL = DefaultImpersonationTTL
	}
	if cfg.VerificationCooldown <= 0 {
		cfg.VerificationCooldown = DefaultVerificationCooldown
	}
	if cfg.VerificationMaxPerHour <= 0 {
		cfg.VerificationMaxPerHour = DefaultVerificationMaxPerHour
	}
	if strings.TrimSpace(cfg.EmailVerificationCallbackURL) == "" {
		cfg.EmailVerificationCallbackURL = "/email-verified"
	}
	if strings.TrimSpace(cfg.PasswordResetPath) == "" {
		cfg.PasswordResetPath = "/reset-password"
	}
	if strings.TrimSpace(cfg.DefaultOAuthCallbackURL) == "" {
		cfg.DefaultOAuthCallbackURL = "/"
	}
	if len(cfg.APIKeyPrefixes) == 0 {
		cfg.APIKeyPrefixes = []string{"rf_", "zts_"}
	}
	if strings.TrimSpace(cfg.DefaultAPIKeyPrefix) == "" {
		cfg.DefaultAPIKeyPrefix = cfg.APIKeyPrefixes[0]
	}
	if cfg.APIKeyDefaultRateLimitWindowMS <= 0 {
		cfg.APIKeyDefaultRateLimitWindowMS = int64((24 * time.Hour) / time.Millisecond)
	}
	if cfg.APIKeyDefaultRateLimitMax <= 0 {
		cfg.APIKeyDefaultRateLimitMax = 1000
	}
	if len(cfg.AdminRoles) == 0 {
		cfg.AdminRoles = []string{"admin", "superadmin"}
	}
	if len(cfg.AllowedRoles) == 0 {
		cfg.AllowedRoles = []string{"user", "admin", "superadmin"}
	}
	if cfg.BcryptCost < bcrypt.MinCost || cfg.BcryptCost > bcrypt.MaxCost {
		cfg.BcryptCost = bcrypt.DefaultCost
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 15 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Manager{
		Store:       store,
		Cfg:         cfg,
		resendTimes: make(map[string][]time.Time),
	}
}

func (m *Manager) now() time.Time {
	if m != nil && m.Cfg.Now != nil {
		return m.Cfg.Now().UTC()
	}
	return time.Now().UTC()
}

// Handler returns a go.laravel.com/web Handler wrapping the Manager's standard
// http.Handler so cookies written by Manager are never double-encoded.
func (m *Manager) Handler() web.Handler {
	return web.WrapHandler(m)
}

// Mount registers the Better Auth Manager on router at BasePath and BasePath/{path...}.
func (m *Manager) Mount(router *routing.Router) {
	if router == nil || m == nil {
		return
	}
	h := m.Handler()
	router.Any(m.Cfg.BasePath, h)
	router.Any(m.Cfg.BasePath+"/{path...}", h)
}

func (m *Manager) isSecureRequest(r *http.Request) bool {
	if m.Cfg.SecureCookies || strings.HasPrefix(strings.ToLower(m.Cfg.AppURL), "https://") {
		return true
	}
	if r != nil && (r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")) {
		return true
	}
	return false
}

func (m *Manager) sessionCookieOptions(r *http.Request, ttl time.Duration) CookieOptions {
	if ttl <= 0 {
		ttl = m.Cfg.SessionTTL
	}
	httpOnly := true
	return CookieOptions{
		Path:     "/",
		MaxAge:   ttl,
		HttpOnly: &httpOnly,
		Secure:   m.isSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
	}
}

// SetSessionCookie writes the signed Better Auth session cookie onto a net/http ResponseWriter.
func (m *Manager) SetSessionCookie(w http.ResponseWriter, r *http.Request, token string, ttl ...time.Duration) {
	dur := m.Cfg.SessionTTL
	if len(ttl) > 0 && ttl[0] > 0 {
		dur = ttl[0]
	}
	http.SetCookie(w, NewSessionCookie(m.Cfg.CookiePrefix, token, m.Cfg.Secret, m.sessionCookieOptions(r, dur)))
}

// SessionCookieRaw builds an unencoded signed session cookie for go.laravel.com/web Response.WithCookie.
func (m *Manager) SessionCookieRaw(r *http.Request, token string, ttl ...time.Duration) *http.Cookie {
	dur := m.Cfg.SessionTTL
	if len(ttl) > 0 && ttl[0] > 0 {
		dur = ttl[0]
	}
	return NewSessionCookieRaw(m.Cfg.CookiePrefix, token, m.Cfg.Secret, m.sessionCookieOptions(r, dur))
}

// ClearSessionCookies expires both plain and __Secure- session cookies plus the admin backup cookie.
func (m *Manager) ClearSessionCookies(w http.ResponseWriter, r *http.Request) {
	opts := m.sessionCookieOptions(r, 0)
	opts.Secure = false
	http.SetCookie(w, ClearSessionCookie(m.Cfg.CookiePrefix, opts))
	opts.Secure = true
	http.SetCookie(w, ClearSessionCookie(m.Cfg.CookiePrefix, opts))
	http.SetCookie(w, &http.Cookie{
		Name:     m.adminBackupCookieName(),
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   m.isSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
	})
}

func (m *Manager) adminBackupCookieName() string {
	return m.Cfg.CookiePrefix + ".admin_session"
}

func (m *Manager) oauthStateCookieName() string {
	return m.Cfg.CookiePrefix + ".oauth_state"
}

// TrustedOriginPatterns returns normalized allowed origin patterns derived from AppURL and TrustedOrigins.
func (m *Manager) TrustedOriginPatterns() []string {
	var patterns []string
	if u, err := url.Parse(m.Cfg.AppURL); err == nil && u.Scheme != "" && u.Host != "" {
		patterns = append(patterns, strings.ToLower(u.Scheme+"://"+u.Host))
	}
	for _, raw := range m.Cfg.TrustedOrigins {
		for _, part := range strings.Split(raw, ",") {
			if p := strings.TrimRight(strings.TrimSpace(part), "/"); p != "" {
				patterns = append(patterns, strings.ToLower(p))
			}
		}
	}
	return patterns
}

// IsTrustedOrigin reports whether origin matches AppURL, reqHost, or a TrustedOrigins entry.
func (m *Manager) IsTrustedOrigin(origin, reqHost string) bool {
	origin = strings.TrimRight(strings.TrimSpace(origin), "/")
	if origin == "" {
		return false
	}
	lower := strings.ToLower(origin)
	if u, err := url.Parse(lower); err == nil && reqHost != "" {
		if strings.EqualFold(u.Host, reqHost) && (u.Scheme == "http" || u.Scheme == "https") {
			return true
		}
	}
	for _, pattern := range m.TrustedOriginPatterns() {
		if matchOriginPattern(pattern, lower) {
			return true
		}
	}
	return false
}

// IsTrustedRequestOrigin checks the Origin header on mutating requests (allowing requests with no Origin header).
func (m *Manager) IsTrustedRequestOrigin(r *http.Request) bool {
	if m.Cfg.DisableOriginCheck || r == nil {
		return true
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	return m.IsTrustedOrigin(origin, strings.TrimSpace(r.Host))
}

func matchOriginPattern(pattern, origin string) bool {
	if pattern == origin {
		return true
	}
	if !strings.Contains(pattern, "*") {
		return false
	}
	parts := strings.Split(pattern, "*")
	if len(parts) != 2 {
		return false
	}
	return strings.HasPrefix(origin, parts[0]) && strings.HasSuffix(origin, parts[1]) && len(origin) >= len(parts[0])+len(parts[1])
}

// ResolveAbsoluteAuthURL ALWAYS returns an absolute http/https URL anchored to
// AppURL (never a relative path, protocol-relative URL, or untrusted external host).
func (m *Manager) ResolveAbsoluteAuthURL(raw, fallbackPath string) string {
	base := strings.TrimRight(strings.TrimSpace(m.Cfg.AppURL), "/")
	if base == "" {
		base = "http://localhost:3000"
	}
	if !strings.HasPrefix(fallbackPath, "/") {
		fallbackPath = "/" + fallbackPath
	}
	candidate := strings.TrimSpace(raw)
	if candidate == "" || strings.HasPrefix(candidate, "//") || strings.ContainsRune(candidate, '\\') {
		return base + fallbackPath
	}
	if strings.HasPrefix(candidate, "/") {
		return base + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return base + fallbackPath
	}
	origin := strings.ToLower(u.Scheme + "://" + u.Host)
	if m.IsTrustedOrigin(origin, "") {
		return u.String()
	}
	return base + fallbackPath
}

// ResolveSafeRedirectPath validates a redirect target, allowing safe relative paths
// or absolute URLs matching AppURL / TrustedOrigins.
func (m *Manager) ResolveSafeRedirectPath(raw, fallback string) string {
	if fallback == "" {
		fallback = "/"
	}
	candidate := strings.TrimSpace(raw)
	if candidate == "" || strings.HasPrefix(candidate, "//") || strings.ContainsRune(candidate, '\\') {
		return fallback
	}
	if strings.HasPrefix(candidate, "/") {
		return candidate
	}
	u, err := url.Parse(candidate)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fallback
	}
	origin := strings.ToLower(u.Scheme + "://" + u.Host)
	if m.IsTrustedOrigin(origin, "") {
		return u.String()
	}
	return fallback
}

func appendQueryParam(rawURL, key, value string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		sep := "?"
		if strings.Contains(rawURL, "?") {
			sep = "&"
		}
		return rawURL + sep + url.QueryEscape(key) + "=" + url.QueryEscape(value)
	}
	q := u.Query()
	q.Set(key, value)
	u.RawQuery = q.Encode()
	return u.String()
}

func (m *Manager) validateNewPassword(password string) *AuthError {
	if len(password) < 8 {
		return &AuthError{
			Status:  http.StatusBadRequest,
			Code:    "PASSWORD_TOO_SHORT",
			Message: "Password must be at least 8 bytes",
		}
	}
	maxLen := 128
	if m.Cfg.UseBcryptForNewPasswords {
		maxLen = MaxBcryptPasswordBytes
	}
	if len(password) > maxLen {
		return &AuthError{
			Status:  http.StatusBadRequest,
			Code:    "PASSWORD_TOO_LONG",
			Message: fmt.Sprintf("Password must be at most %d bytes", maxLen),
		}
	}
	return nil
}

func (m *Manager) hashPassword(ctx context.Context, plain string) (string, error) {
	if m.Cfg.UseBcryptForNewPasswords {
		return HashBcrypt(plain, m.Cfg.BcryptCost)
	}
	return HashScryptRandomContext(ctx, plain)
}

func (m *Manager) verifyAndMaybeUpgradePassword(ctx context.Context, acc *Account, plain string) (bool, error) {
	if acc == nil || acc.Password == nil || *acc.Password == "" {
		return false, nil
	}
	match, err := verifyPasswordWithOptions(ctx, plain, *acc.Password, m.Cfg.BcryptCost, getDefaultScryptSem(), m.Cfg.UseBcryptForNewPasswords)
	if err != nil {
		return false, err
	}
	if !match.Matched {
		return false, nil
	}
	if m.Cfg.UseBcryptForNewPasswords && match.NeedsRehash && match.UpgradedHash != "" {
		_ = m.Store.UpdateAccountPassword(ctx, acc.ID, match.UpgradedHash, m.now())
	}
	return true, nil
}

// ComputeResendQuotaStatus computes per-email cooldown and rolling hourly quota state.
func ComputeResendQuotaStatus(timestamps []time.Time, now time.Time, cooldown time.Duration, maxPerHour int) ResendQuotaStatus {
	if cooldown <= 0 {
		cooldown = DefaultVerificationCooldown
	}
	if maxPerHour <= 0 {
		maxPerHour = DefaultVerificationMaxPerHour
	}
	cutoff := now.Add(-time.Hour)
	recent := make([]time.Time, 0, len(timestamps))
	for _, ts := range timestamps {
		if ts.After(cutoff) {
			recent = append(recent, ts.UTC())
		}
	}
	status := ResendQuotaStatus{
		CanResend:       true,
		MaxPerHour:      maxPerHour,
		SendsInLastHour: len(recent),
	}
	if len(recent) == 0 {
		return status
	}
	latest := recent[0]
	earliest := recent[0]
	for _, ts := range recent[1:] {
		if ts.After(latest) {
			latest = ts
		}
		if ts.Before(earliest) {
			earliest = ts
		}
	}
	var blockedUntil time.Time
	if len(recent) >= maxPerHour {
		if quotaAt := earliest.Add(time.Hour); quotaAt.After(now) {
			blockedUntil = quotaAt
		}
	}
	if cooldownUntil := latest.Add(cooldown); cooldownUntil.After(now) && cooldownUntil.After(blockedUntil) {
		blockedUntil = cooldownUntil
	}
	if !blockedUntil.IsZero() {
		at := blockedUntil.UTC().Format(time.RFC3339)
		status.CanResend = false
		status.CanResendAt = &at
	}
	return status
}

// GetVerificationResendStatus returns the current per-email verification resend status.
func (m *Manager) GetVerificationResendStatus(email string) ResendQuotaStatus {
	norm := strings.ToLower(strings.TrimSpace(email))
	m.resendMu.Lock()
	defer m.resendMu.Unlock()
	return ComputeResendQuotaStatus(m.resendTimes[norm], m.now(), m.Cfg.VerificationCooldown, m.Cfg.VerificationMaxPerHour)
}

// reserveVerificationResend atomically checks & reserves a verification email slot for email.
// Callers MUST invoke the returned rollback func if email delivery fails so transient errors
// never consume quota or lock out retries.
func (m *Manager) reserveVerificationResend(email string) (status ResendQuotaStatus, rollback func(), err error) {
	norm := strings.ToLower(strings.TrimSpace(email))
	now := m.now()

	m.resendMu.Lock()
	defer m.resendMu.Unlock()

	existing := m.resendTimes[norm]
	curr := ComputeResendQuotaStatus(existing, now, m.Cfg.VerificationCooldown, m.Cfg.VerificationMaxPerHour)
	if !curr.CanResend {
		msg := "Please wait before requesting another verification email."
		if curr.SendsInLastHour >= curr.MaxPerHour {
			msg = fmt.Sprintf("You can only request up to %d verification emails per hour. Please try again later.", curr.MaxPerHour)
		} else if curr.CanResendAt != nil {
			if at, parseErr := time.Parse(time.RFC3339, *curr.CanResendAt); parseErr == nil {
				secs := max(int(math.Ceil(at.Sub(now).Seconds())), 1)
				msg = fmt.Sprintf("Please wait %d seconds before requesting another verification email.", secs)
			}
		}
		return curr, func() {}, &AuthError{
			Status:  http.StatusTooManyRequests,
			Code:    "VERIFICATION_EMAIL_RATE_LIMITED",
			Message: msg,
		}
	}

	cutoff := now.Add(-time.Hour)
	if len(m.resendTimes) > 256 && !now.Before(m.resendNextPrune) {
		for k, times := range m.resendTimes {
			hasActive := false
			for _, ts := range times {
				if ts.After(cutoff) {
					hasActive = true
					break
				}
			}
			if !hasActive {
				delete(m.resendTimes, k)
			}
		}
		m.resendNextPrune = now.Add(5 * time.Minute)
	}
	kept := make([]time.Time, 0, len(existing)+1)
	for _, ts := range existing {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	m.resendTimes[norm] = kept
	nextStatus := ComputeResendQuotaStatus(kept, now, m.Cfg.VerificationCooldown, m.Cfg.VerificationMaxPerHour)

	rolledBack := false
	rollback = func() {
		m.resendMu.Lock()
		defer m.resendMu.Unlock()
		if rolledBack {
			return
		}
		rolledBack = true
		list := m.resendTimes[norm]
		for i := len(list) - 1; i >= 0; i-- {
			if list[i].Equal(now) {
				list = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(list) == 0 {
			delete(m.resendTimes, norm)
		} else {
			m.resendTimes[norm] = list
		}
	}
	return nextStatus, rollback, nil
}

// CreateSession creates a new session for userID in Store.
func (m *Manager) CreateSession(ctx context.Context, userID string, r *http.Request, impersonatedBy *string, ttlOverride ...time.Duration) (*SessionEnvelope, error) {
	user, err := m.Store.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	now := m.now()
	if user.IsBannedAt(now) && impersonatedBy == nil {
		return nil, ErrUserBanned
	}
	if m.Cfg.RequireEmailVerification && !user.EmailVerified && impersonatedBy == nil {
		return nil, ErrEmailNotVerified
	}

	ttl := m.Cfg.SessionTTL
	if len(ttlOverride) > 0 && ttlOverride[0] > 0 {
		ttl = ttlOverride[0]
	}

	var ipPtr, uaPtr *string
	if r != nil {
		if ip := extractClientIP(r); ip != "" {
			ipPtr = &ip
		}
		if ua := strings.TrimSpace(r.UserAgent()); ua != "" {
			uaPtr = &ua
		}
	}

	sess := &Session{
		ID:             newID("ses"),
		Token:          randomHex(32),
		UserID:         user.ID,
		ExpiresAt:      now.Add(ttl),
		IPAddress:      ipPtr,
		UserAgent:      uaPtr,
		ImpersonatedBy: impersonatedBy,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := m.Store.CreateSession(ctx, sess); err != nil {
		return nil, err
	}
	return &SessionEnvelope{Session: *sess, User: *user}, nil
}

// LookupSessionByToken loads an active session + user and applies sliding expiry
// refresh when now - lastUpdated >= SessionUpdateAge (unless disableRefresh is true).
func (m *Manager) LookupSessionByToken(ctx context.Context, token string, disableRefresh bool) (env *SessionEnvelope, refreshed bool, err error) {
	if token == "" {
		return nil, false, nil
	}
	now := m.now()
	sess, err := m.Store.GetSessionByToken(ctx, token)
	if errors.Is(err, ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !sess.ExpiresAt.After(now) {
		_ = m.Store.DeleteSessionByID(ctx, sess.ID)
		return nil, false, nil
	}
	user, err := m.Store.GetUserByID(ctx, sess.UserID)
	if errors.Is(err, ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if user.IsBannedAt(now) && sess.ImpersonatedBy == nil {
		return nil, false, nil
	}

	if !disableRefresh {
		lastUpdated := sess.UpdatedAt
		if lastUpdated.IsZero() {
			lastUpdated = sess.CreatedAt
		}
		if now.Sub(lastUpdated) >= m.Cfg.SessionUpdateAge {
			newExp := now.Add(m.Cfg.SessionTTL)
			if err := m.Store.UpdateSessionExpiry(ctx, sess.ID, newExp, now); err == nil {
				sess.ExpiresAt = newExp
				sess.UpdatedAt = now
				refreshed = true
			}
		}
	}
	return &SessionEnvelope{Session: *sess, User: *user}, refreshed, nil
}

func (m *Manager) hasAPIKeyPrefix(token string) bool {
	for _, p := range m.Cfg.APIKeyPrefixes {
		if p != "" && strings.HasPrefix(token, p) {
			return true
		}
	}
	return false
}

func (m *Manager) extractAPIKey(r *http.Request) string {
	if r == nil {
		return ""
	}
	if k := strings.TrimSpace(r.Header.Get("x-api-key")); k != "" {
		return k
	}
	if authz := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		tok := strings.TrimSpace(authz[7:])
		if m.hasAPIKeyPrefix(tok) {
			return tok
		}
	}
	return ""
}

// VerifyAPIKey validates a raw API key (e.g. `rf_...` or `zts_...`) against the
// Store, enforcing enabled, expiration, user ban status, and per-key rate limits.
func (m *Manager) VerifyAPIKey(ctx context.Context, rawKey string) (*APIKey, *User, error) {
	rawKey = strings.TrimSpace(rawKey)
	if rawKey == "" {
		return nil, nil, nil
	}
	hashed := HashAPIKey(rawKey)
	key, err := m.Store.GetAPIKeyByHash(ctx, hashed)
	if errors.Is(err, ErrNotFound) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	now := m.now()
	if !key.Enabled {
		return nil, nil, nil
	}
	if key.ExpiresAt != nil && !key.ExpiresAt.After(now) {
		return nil, nil, nil
	}
	user, err := m.Store.GetUserByID(ctx, key.UserID)
	if errors.Is(err, ErrNotFound) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if user.IsBannedAt(now) {
		return nil, nil, nil
	}

	nextCount := key.RequestCount + 1
	if key.RateLimitEnabled && key.RateLimitTimeWindow > 0 && key.RateLimitMax > 0 {
		window := time.Duration(key.RateLimitTimeWindow) * time.Millisecond
		if key.LastRequest != nil && now.Sub(*key.LastRequest) < window {
			if key.RequestCount >= key.RateLimitMax {
				return nil, nil, ErrAPIKeyRateLimited
			}
		} else {
			nextCount = 1
		}
	}
	_ = m.Store.RecordAPIKeyUsage(ctx, key.ID, nextCount, now)
	key.RequestCount = nextCount
	t := now
	key.LastRequest = &t
	return key, user, nil
}

// ResolveRequest resolves a SessionEnvelope from signed session cookie,
// Authorization: Bearer token, or rf_/zts_ API key (x-api-key or Bearer).
func (m *Manager) ResolveRequest(ctx context.Context, r *http.Request) (*SessionEnvelope, bool, error) {
	if m == nil || r == nil {
		return nil, false, nil
	}
	disableRefresh := strings.EqualFold(r.URL.Query().Get("disableRefresh"), "true")

	if tok, _, ok := ExtractSessionToken(r, m.Cfg.CookiePrefix, m.Cfg.Secret); ok && tok != "" {
		return m.LookupSessionByToken(ctx, tok, disableRefresh)
	}

	if apiKey := m.extractAPIKey(r); apiKey != "" {
		key, user, err := m.VerifyAPIKey(ctx, apiKey)
		if err != nil || key == nil || user == nil {
			return nil, false, err
		}
		now := m.now()
		return &SessionEnvelope{
			Session: Session{
				ID:        "apikey:" + key.ID,
				Token:     "",
				UserID:    user.ID,
				ExpiresAt: now.Add(time.Hour),
				CreatedAt: now,
				UpdatedAt: now,
			},
			User: *user,
		}, false, nil
	}

	if authz := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		rawTok := strings.TrimSpace(authz[7:])
		if rawTok != "" {
			if tok, ok := VerifyCookieValue(rawTok, m.Cfg.Secret); ok {
				if env, refreshed, err := m.LookupSessionByToken(ctx, tok, disableRefresh); env != nil || err != nil {
					return env, refreshed, err
				}
			}
			return m.LookupSessionByToken(ctx, rawTok, disableRefresh)
		}
	}
	return nil, false, nil
}

// RollbackCreatedUser removes a newly created user in FK-safe child-before-parent
// order (accounts -> verifications -> sessions -> user).
func (m *Manager) RollbackCreatedUser(ctx context.Context, userID, email string, verificationIDs ...string) {
	_ = m.deleteUserRecords(ctx, userID, email, verificationIDs...)
}

func (m *Manager) deleteUserRecords(ctx context.Context, userID, email string, verificationIDs ...string) error {
	var errs []error
	recordErr := func(op string, err error) {
		if err != nil && !errors.Is(err, ErrNotFound) {
			errs = append(errs, fmt.Errorf("betterauth: %s: %w", op, err))
		}
	}
	recordErr("delete user accounts", m.Store.DeleteUserAccounts(ctx, userID))
	for _, vid := range verificationIDs {
		if vid != "" {
			recordErr("delete verification", m.Store.DeleteVerificationByID(ctx, vid))
		}
	}
	if email != "" {
		recordErr("delete verifications by email", m.Store.DeleteVerificationsByIdentifier(ctx, strings.ToLower(strings.TrimSpace(email))))
	}
	recordErr("delete user sessions", m.Store.DeleteUserSessions(ctx, userID))
	recordErr("delete user", m.Store.DeleteUser(ctx, userID))
	return errors.Join(errs...)
}

// IssueAndSendVerificationEmail creates a single-use verification token, enforces
// per-email cooldown + hourly quota, sends an absolute AppURL link via SendMail,
// and atomically rolls back BOTH the token and quota reservation on mail error.
func (m *Manager) IssueAndSendVerificationEmail(ctx context.Context, user *User, callbackURL string) (ResendQuotaStatus, string, error) {
	if m.Cfg.SendMail == nil {
		return ResendQuotaStatus{}, "", ErrEmailNotConfigured
	}
	if user == nil {
		return ResendQuotaStatus{}, "", &AuthError{Status: http.StatusNotFound, Code: "USER_NOT_FOUND", Message: "User not found"}
	}
	if user.EmailVerified {
		return ResendQuotaStatus{}, "", &AuthError{Status: http.StatusBadRequest, Code: "EMAIL_ALREADY_VERIFIED", Message: "Email is already verified"}
	}

	status, releaseQuota, err := m.reserveVerificationResend(user.Email)
	if err != nil {
		return status, "", err
	}

	now := m.now()
	token := randomHex(32)
	verID := newID("ver")
	payload, _ := json.Marshal(map[string]string{
		"userId": user.ID,
		"email":  strings.ToLower(strings.TrimSpace(user.Email)),
	})
	v := &Verification{
		ID:         verID,
		Identifier: "verify-email:" + token,
		Value:      string(payload),
		ExpiresAt:  now.Add(m.Cfg.VerificationTokenTTL),
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if err := m.Store.CreateVerification(ctx, v); err != nil {
		releaseQuota()
		return status, "", fmt.Errorf("betterauth: store verification token: %w", err)
	}

	safeCallback := m.ResolveSafeRedirectPath(callbackURL, m.Cfg.EmailVerificationCallbackURL)
	verifyURL := m.ResolveAbsoluteAuthURL(m.Cfg.BasePath+"/verify-email", m.Cfg.BasePath+"/verify-email")
	verifyURL = appendQueryParam(verifyURL, "token", token)
	verifyURL = appendQueryParam(verifyURL, "callbackURL", safeCallback)

	subject, htmlBody, textBody := RenderVerificationEmail(m.Cfg.BrandName, verifyURL)
	if err := m.Cfg.SendMail(ctx, EmailMessage{
		Kind:           "verification",
		To:             user.Email,
		Subject:        subject,
		HTML:           htmlBody,
		Text:           textBody,
		ActionURL:      verifyURL,
		Token:          token,
		IdempotencyKey: "verify-email/" + verID,
	}); err != nil {
		// Atomic rollback: remove verification token AND release cooldown/quota slot!
		_ = m.Store.DeleteVerificationByID(ctx, verID)
		releaseQuota()
		return m.GetVerificationResendStatus(user.Email), verID, fmt.Errorf("betterauth: send verification email: %w", err)
	}

	return status, verID, nil
}

// IssueAndSendPasswordResetEmail creates a single-use reset token, builds an
// ALWAYS-absolute AppURL reset link, delivers it via SendMail, and rolls back
// the verification token on delivery failure.
func (m *Manager) IssueAndSendPasswordResetEmail(ctx context.Context, user *User, redirectTo string) error {
	if m.Cfg.SendMail == nil {
		return ErrEmailNotConfigured
	}
	if user == nil {
		return &AuthError{Status: http.StatusNotFound, Code: "USER_NOT_FOUND", Message: "User not found"}
	}
	now := m.now()
	token := randomHex(32)
	verID := newID("ver")
	v := &Verification{
		ID:         verID,
		Identifier: "reset-password:" + token,
		Value:      user.ID,
		ExpiresAt:  now.Add(m.Cfg.ResetPasswordTokenTTL),
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if err := m.Store.CreateVerification(ctx, v); err != nil {
		return fmt.Errorf("betterauth: store reset token: %w", err)
	}

	absTarget := m.ResolveAbsoluteAuthURL(redirectTo, m.Cfg.PasswordResetPath)
	resetURL := appendQueryParam(absTarget, "token", token)
	subject, htmlBody, textBody := RenderResetPasswordEmail(m.Cfg.BrandName, resetURL)

	if err := m.Cfg.SendMail(ctx, EmailMessage{
		Kind:           "password_reset",
		To:             user.Email,
		Subject:        subject,
		HTML:           htmlBody,
		Text:           textBody,
		ActionURL:      resetURL,
		Token:          token,
		IdempotencyKey: "reset-password/" + verID,
	}); err != nil {
		_ = m.Store.DeleteVerificationByID(ctx, verID)
		return fmt.Errorf("betterauth: send password reset email: %w", err)
	}
	return nil
}

// IssueAndSendChangeEmailConfirmation creates a single-use change-email token,
// builds an absolute AppURL confirmation link, and rolls back on mail error.
func (m *Manager) IssueAndSendChangeEmailConfirmation(ctx context.Context, user *User, newEmail, callbackURL string) error {
	if m.Cfg.SendMail == nil {
		return ErrEmailNotConfigured
	}
	if user == nil {
		return &AuthError{Status: http.StatusNotFound, Code: "USER_NOT_FOUND", Message: "User not found"}
	}
	now := m.now()
	token := randomHex(32)
	verID := newID("ver")
	payload, _ := json.Marshal(map[string]string{
		"userId":   user.ID,
		"newEmail": strings.ToLower(strings.TrimSpace(newEmail)),
	})
	v := &Verification{
		ID:         verID,
		Identifier: "change-email:" + token,
		Value:      string(payload),
		ExpiresAt:  now.Add(m.Cfg.ChangeEmailTokenTTL),
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if err := m.Store.CreateVerification(ctx, v); err != nil {
		return fmt.Errorf("betterauth: store change-email token: %w", err)
	}

	safeCallback := m.ResolveSafeRedirectPath(callbackURL, "/settings")
	confirmURL := m.ResolveAbsoluteAuthURL(m.Cfg.BasePath+"/verify-change-email", m.Cfg.BasePath+"/verify-change-email")
	confirmURL = appendQueryParam(confirmURL, "token", token)
	confirmURL = appendQueryParam(confirmURL, "callbackURL", safeCallback)

	subject, htmlBody, textBody := RenderChangeEmailConfirmation(m.Cfg.BrandName, confirmURL)
	if err := m.Cfg.SendMail(ctx, EmailMessage{
		Kind:           "change_email",
		To:             newEmail,
		Subject:        subject,
		HTML:           htmlBody,
		Text:           textBody,
		ActionURL:      confirmURL,
		Token:          token,
		IdempotencyKey: "change-email/" + verID,
	}); err != nil {
		_ = m.Store.DeleteVerificationByID(ctx, verID)
		return fmt.Errorf("betterauth: send change email confirmation: %w", err)
	}
	return nil
}

func (m *Manager) isAdminRole(role string) bool {
	lower := strings.ToLower(strings.TrimSpace(role))
	for _, r := range m.Cfg.AdminRoles {
		if strings.EqualFold(r, lower) {
			return true
		}
	}
	return false
}

func (m *Manager) isAllowedRole(role string) bool {
	lower := strings.ToLower(strings.TrimSpace(role))
	for _, r := range m.Cfg.AllowedRoles {
		if strings.EqualFold(r, lower) {
			return true
		}
	}
	return false
}

// RenderVerificationEmail renders clean HTML & text templates for email verification.
func RenderVerificationEmail(brand, verifyURL string) (subject, htmlBody, textBody string) {
	subject = "Verify your email address"
	htmlBody = renderActionEmailHTML(
		brand,
		fmt.Sprintf("Verify your %s email address.", brand),
		"Verify Your Email Address",
		[]string{fmt.Sprintf("Confirm your email address to activate your %s account.", brand)},
		"Verify Now",
		verifyURL,
		"If you didn't request this verification email, you can safely ignore it.",
	)
	textBody = fmt.Sprintf("Verify your %s email address:\n\n%s\n\nIf you didn't request this email, you can safely ignore it.", brand, verifyURL)
	return subject, htmlBody, textBody
}

// RenderResetPasswordEmail renders clean HTML & text templates for password reset.
func RenderResetPasswordEmail(brand, resetURL string) (subject, htmlBody, textBody string) {
	subject = "Reset Password Link"
	htmlBody = renderActionEmailHTML(
		brand,
		fmt.Sprintf("Reset your %s password.", brand),
		"Reset Your Password",
		[]string{
			fmt.Sprintf("We received a request to reset the password for your %s account.", brand),
			"Click the button below to set a new password:",
		},
		"Reset Password",
		resetURL,
		"If you didn't request a password reset, you can safely ignore this email. Your password will not be changed.",
	)
	textBody = fmt.Sprintf("Reset your %s password:\n\n%s\n\nIf you didn't request a password reset, you can safely ignore this email.", brand, resetURL)
	return subject, htmlBody, textBody
}

// RenderChangeEmailConfirmation renders clean HTML & text templates for email change confirmation.
func RenderChangeEmailConfirmation(brand, confirmURL string) (subject, htmlBody, textBody string) {
	subject = "Confirm Your New Email Address"
	htmlBody = renderActionEmailHTML(
		brand,
		fmt.Sprintf("Confirm your new email address for %s.", brand),
		"Confirm Your New Email Address",
		[]string{fmt.Sprintf("Click the button below to confirm changing your %s email address.", brand)},
		"Confirm Email",
		confirmURL,
		"If you didn't request this change, you can safely ignore this email.",
	)
	textBody = fmt.Sprintf("Confirm your new %s email address:\n\n%s\n", brand, confirmURL)
	return subject, htmlBody, textBody
}

func renderActionEmailHTML(brand, previewText, heading string, paragraphs []string, ctaLabel, actionURL, footerText string) string {
	escURL := html.EscapeString(actionURL)
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>`)
	b.WriteString(`<body style="margin:0 auto;background-color:#ffffff;padding:8px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#111111;">`)
	if previewText != "" {
		b.WriteString(`<div style="display:none;max-height:0;overflow:hidden;opacity:0;">` + html.EscapeString(previewText) + `</div>`)
	}
	b.WriteString(`<div style="margin:40px auto;max-width:465px;border:1px solid #eaeaea;border-radius:8px;padding:24px;">`)
	b.WriteString(`<p style="margin:0 0 8px 0;text-align:center;font-size:12px;font-weight:600;letter-spacing:0.06em;text-transform:uppercase;color:#666666;">` + html.EscapeString(brand) + `</p>`)
	b.WriteString(`<h1 style="margin:8px 0 24px 0;padding:0;text-align:center;font-size:24px;font-weight:700;color:#111111;">` + html.EscapeString(heading) + `</h1>`)
	for _, p := range paragraphs {
		b.WriteString(`<p style="margin:0 0 14px 0;font-size:14px;line-height:24px;color:#111111;">` + html.EscapeString(p) + `</p>`)
	}
	b.WriteString(`<div style="margin:28px 0;text-align:center;"><a href="` + escURL + `" style="display:inline-block;border-radius:8px;background-color:#111111;color:#ffffff;padding:12px 22px;font-size:13px;font-weight:600;text-decoration:none;"><span style="color:#ffffff;">` + html.EscapeString(ctaLabel) + `</span></a></div>`)
	b.WriteString(`<p style="margin:0 0 8px 0;font-size:12px;line-height:20px;color:#666666;">Or copy and paste this URL into your browser:</p>`)
	b.WriteString(`<p style="margin:0 0 20px 0;font-size:12px;line-height:20px;word-break:break-all;"><a href="` + escURL + `" style="color:#2563eb;text-decoration:underline;">` + escURL + `</a></p>`)
	b.WriteString(`<hr style="margin:24px 0;border:none;border-top:1px solid #eaeaea;">`)
	if footerText != "" {
		b.WriteString(`<p style="margin:0;font-size:12px;line-height:20px;color:#666666;">` + html.EscapeString(footerText) + `</p>`)
	}
	b.WriteString(`</div></body></html>`)
	return b.String()
}

func randomHex(nBytes int) string {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)
}

func newID(prefix string) string {
	return prefix + "_" + randomHex(12)
}

func randomURLToken(nBytes int) string {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

func extractClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if ip := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); ip != "" {
		return ip
	}
	if ip := strings.TrimSpace(r.Header.Get("X-Real-IP")); ip != "" {
		return ip
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	if host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr)); err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func isValidUsername(u string) bool {
	if len(u) < 2 || len(u) > 40 {
		return false
	}
	for i := 0; i < len(u); i++ {
		c := u[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func (m *Manager) exchangeOAuthCode(ctx context.Context, provider string, cfg OAuthProviderConfig, code, redirectURI string) (OAuthProfile, error) {
	if cfg.ExchangeFunc != nil {
		return cfg.ExchangeFunc(ctx, code, redirectURI)
	}
	switch provider {
	case "github":
		return m.exchangeGitHubOAuth(ctx, cfg, code, redirectURI)
	case "google":
		return m.exchangeGoogleOAuth(ctx, cfg, code, redirectURI)
	default:
		return OAuthProfile{}, fmt.Errorf("betterauth: oauth provider %q requires ExchangeFunc", provider)
	}
}

func (m *Manager) exchangeGitHubOAuth(ctx context.Context, cfg OAuthProviderConfig, code, redirectURI string) (OAuthProfile, error) {
	tokenURL := cfg.TokenURL
	if tokenURL == "" {
		tokenURL = "https://github.com/login/oauth/access_token"
	}
	userURL := cfg.UserInfoURL
	if userURL == "" {
		userURL = "https://api.github.com/user"
	}
	emailsURL := cfg.EmailsURL
	if emailsURL == "" {
		emailsURL = "https://api.github.com/user/emails"
	}

	form := url.Values{
		"client_id":     {cfg.ClientID},
		"client_secret": {cfg.ClientSecret},
		"code":          {code},
		"redirect_uri":  {redirectURI},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return OAuthProfile{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := m.Cfg.HTTPClient.Do(req)
	if err != nil {
		return OAuthProfile{}, err
	}
	defer resp.Body.Close()

	var tok struct {
		AccessToken string `json:"access_token"`
		Scope       string `json:"scope"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil || tok.AccessToken == "" {
		return OAuthProfile{}, errors.New("betterauth: github token exchange failed")
	}

	uReq, err := http.NewRequestWithContext(ctx, http.MethodGet, userURL, nil)
	if err != nil {
		return OAuthProfile{}, err
	}
	uReq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	uReq.Header.Set("Accept", "application/vnd.github+json")
	uResp, err := m.Cfg.HTTPClient.Do(uReq)
	if err != nil {
		return OAuthProfile{}, err
	}
	defer uResp.Body.Close()

	var ghUser struct {
		ID        int64  `json:"id"`
		Login     string `json:"login"`
		Name      string `json:"name"`
		Email     string `json:"email"`
		AvatarURL string `json:"avatar_url"`
	}
	if err := json.NewDecoder(uResp.Body).Decode(&ghUser); err != nil || ghUser.ID == 0 {
		return OAuthProfile{}, errors.New("betterauth: github user profile fetch failed")
	}

	scope := strings.TrimSpace(tok.Scope)
	if hdr := strings.TrimSpace(uResp.Header.Get("X-OAuth-Scopes")); hdr != "" {
		scope = hdr
	}

	email := strings.TrimSpace(ghUser.Email)
	verified := email != ""
	if email == "" {
		if eReq, err := http.NewRequestWithContext(ctx, http.MethodGet, emailsURL, nil); err == nil {
			eReq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
			eReq.Header.Set("Accept", "application/vnd.github+json")
			if eResp, err := m.Cfg.HTTPClient.Do(eReq); err == nil {
				defer eResp.Body.Close()
				var emails []struct {
					Email    string `json:"email"`
					Primary  bool   `json:"primary"`
					Verified bool   `json:"verified"`
				}
				if json.NewDecoder(eResp.Body).Decode(&emails) == nil {
					for _, e := range emails {
						if e.Primary && e.Verified {
							email = e.Email
							verified = true
							break
						}
					}
					if email == "" {
						for _, e := range emails {
							if e.Verified {
								email = e.Email
								verified = true
								break
							}
						}
					}
				}
			}
		}
	}

	name := strings.TrimSpace(ghUser.Name)
	if name == "" {
		name = ghUser.Login
	}
	return OAuthProfile{
		AccountID:     strconv.FormatInt(ghUser.ID, 10),
		Email:         email,
		EmailVerified: verified,
		Name:          name,
		Username:      ghUser.Login,
		AvatarURL:     ghUser.AvatarURL,
		AccessToken:   tok.AccessToken,
		Scope:         scope,
	}, nil
}

func (m *Manager) exchangeGoogleOAuth(ctx context.Context, cfg OAuthProviderConfig, code, redirectURI string) (OAuthProfile, error) {
	tokenURL := cfg.TokenURL
	if tokenURL == "" {
		tokenURL = "https://oauth2.googleapis.com/token"
	}
	userURL := cfg.UserInfoURL
	if userURL == "" {
		userURL = "https://www.googleapis.com/oauth2/v3/userinfo"
	}

	form := url.Values{
		"client_id":     {cfg.ClientID},
		"client_secret": {cfg.ClientSecret},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"grant_type":    {"authorization_code"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return OAuthProfile{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := m.Cfg.HTTPClient.Do(req)
	if err != nil {
		return OAuthProfile{}, err
	}
	defer resp.Body.Close()

	var tok struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		IDToken      string `json:"id_token"`
		Scope        string `json:"scope"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil || tok.AccessToken == "" {
		return OAuthProfile{}, errors.New("betterauth: google token exchange failed")
	}

	uReq, err := http.NewRequestWithContext(ctx, http.MethodGet, userURL, nil)
	if err != nil {
		return OAuthProfile{}, err
	}
	uReq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	uResp, err := m.Cfg.HTTPClient.Do(uReq)
	if err != nil {
		return OAuthProfile{}, err
	}
	defer uResp.Body.Close()

	var gUser struct {
		Sub           string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
		Picture       string `json:"picture"`
	}
	if err := json.NewDecoder(uResp.Body).Decode(&gUser); err != nil || gUser.Sub == "" {
		return OAuthProfile{}, errors.New("betterauth: google userinfo fetch failed")
	}
	return OAuthProfile{
		AccountID:     gUser.Sub,
		Email:         gUser.Email,
		EmailVerified: gUser.EmailVerified,
		Name:          gUser.Name,
		AvatarURL:     gUser.Picture,
		AccessToken:   tok.AccessToken,
		RefreshToken:  tok.RefreshToken,
		IDToken:       tok.IDToken,
		Scope:         tok.Scope,
	}, nil
}

// Context helpers for passing resolved Better Auth sessions & API keys through request middleware.
type authCtxKey int

const (
	sessionContextKey authCtxKey = iota + 1
	apiKeyContextKey
)

// WithSession attaches a resolved SessionEnvelope to ctx.
func WithSession(ctx context.Context, env *SessionEnvelope) context.Context {
	return context.WithValue(ctx, sessionContextKey, env)
}

// SessionFromContext retrieves the SessionEnvelope attached via WithSession, or nil.
func SessionFromContext(ctx context.Context) *SessionEnvelope {
	if ctx == nil {
		return nil
	}
	env, _ := ctx.Value(sessionContextKey).(*SessionEnvelope)
	return env
}

// WithAPIKey attaches a verified APIKey to ctx.
func WithAPIKey(ctx context.Context, key *APIKey) context.Context {
	return context.WithValue(ctx, apiKeyContextKey, key)
}

// APIKeyFromContext retrieves the APIKey attached via WithAPIKey, or nil.
func APIKeyFromContext(ctx context.Context) *APIKey {
	if ctx == nil {
		return nil
	}
	k, _ := ctx.Value(apiKeyContextKey).(*APIKey)
	return k
}

// Unused guard to keep slices imported if refactored later.
var _ = slices.Contains[[]string]
