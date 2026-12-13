// Package betterauth provides Better Auth compatibility primitives for Laravel
// for Go applications:
//   - Pure-Go Better Auth scrypt password verification & hashing (N=16384, r=16,
//     p=1, dkLen=64, NFKC-normalized) plus bcrypt hashing and lazy upgrade
//   - Exact Better Auth / better-call HMAC-SHA256 signed cookie signing &
//     verification supporting both <prefix>.session_token and
//     __Secure-<prefix>.session_token
//   - Better Auth API key SHA-256 base64url hashing & verification
//   - Better Auth + Prisma JSON export bundle normalization & import preserving
//     Polar external customer IDs
package betterauth

import (
	"context"
	"net/http"
	"slices"
	"strings"

	laravel "go.laravel.com"
	"golang.org/x/crypto/bcrypt"
)

// DefaultCookiePrefix is Better Auth's default cookie prefix.
const DefaultCookiePrefix = "better-auth"

// Config holds settings for the betterauth Laravel package.
type Config struct {
	// Secret is BETTER_AUTH_SECRET used to sign and verify Better Auth cookies.
	Secret string

	// CookiePrefix is the Better Auth cookie prefix (e.g. "better-auth" or
	// "tinkerer-club"). Set via BETTER_AUTH_COOKIE_PREFIX.
	CookiePrefix string

	// SecureCookies instructs NewSessionCookie to emit __Secure-<prefix>.session_token
	// with Secure=true. Set via BETTER_AUTH_SECURE_COOKIES.
	SecureCookies bool

	// MaxConcurrentScrypt caps simultaneous scrypt derivations (default 4, clamped 1..64).
	MaxConcurrentScrypt int

	// BcryptCost is the target bcrypt cost for lazy upgrades and new hashes (default bcrypt.DefaultCost = 10).
	BcryptCost int

	// AllowedRoles restricts imported user roles (default: user, admin, superadmin).
	AllowedRoles []string

	// AllowedPlans restricts imported user plans (default: free, pro, lifetime).
	AllowedPlans []string
}

// Service is the betterauth Laravel package and runtime service.
type Service struct {
	configure []func(*Config)
	cfg       Config
	sem       chan struct{}
}

// New creates a betterauth Laravel package.
func New(configure ...func(*Config)) *Service {
	return &Service{configure: configure}
}

// Register installs betterauth into a Laravel application.
func (s *Service) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := Config{
		Secret:              env.String("BETTER_AUTH_SECRET", ""),
		CookiePrefix:        env.String("BETTER_AUTH_COOKIE_PREFIX", DefaultCookiePrefix),
		SecureCookies:       env.Bool("BETTER_AUTH_SECURE_COOKIES", false),
		MaxConcurrentScrypt: env.Int("BETTERAUTH_MIGRATE_MAX_CONCURRENT_SCRYPT", DefaultMaxConcurrentScrypt),
		BcryptCost:          env.Int("BCRYPT_ROUNDS", bcrypt.DefaultCost),
		AllowedRoles:        []string{"user", "admin", "superadmin"},
		AllowedPlans:        []string{"free", "pro", "lifetime"},
	}

	for _, fn := range s.configure {
		fn(&cfg)
	}

	if strings.TrimSpace(cfg.CookiePrefix) == "" {
		cfg.CookiePrefix = DefaultCookiePrefix
	}
	if cfg.MaxConcurrentScrypt < 1 {
		cfg.MaxConcurrentScrypt = 1
	} else if cfg.MaxConcurrentScrypt > 64 {
		cfg.MaxConcurrentScrypt = 64
	}
	if cfg.BcryptCost < bcrypt.MinCost || cfg.BcryptCost > bcrypt.MaxCost {
		cfg.BcryptCost = bcrypt.DefaultCost
	}

	s.cfg = cfg
	s.sem = make(chan struct{}, cfg.MaxConcurrentScrypt)

	app.Services(s)
	return nil
}

// From returns the registered betterauth Service from ctx.
func From(ctx context.Context) *Service {
	return laravel.ServicesOf[*Service](ctx)
}

// Config returns a copy of the resolved configuration (note: callers should
// avoid logging Secret).
func (s *Service) Config() Config {
	cp := s.cfg
	cp.AllowedRoles = slices.Clone(s.cfg.AllowedRoles)
	cp.AllowedPlans = slices.Clone(s.cfg.AllowedPlans)
	return cp
}

// ImportConfig builds an ImportConfig honoring the service's configured
// AllowedRoles and AllowedPlans allowlists.
func (s *Service) ImportConfig() ImportConfig {
	cfg := DefaultImportConfig()
	if len(s.cfg.AllowedRoles) > 0 {
		cfg.AllowedRoles = slices.Clone(s.cfg.AllowedRoles)
	}
	if len(s.cfg.AllowedPlans) > 0 {
		cfg.AllowedPlans = slices.Clone(s.cfg.AllowedPlans)
	}
	return cfg
}

// VerifyPassword verifies plain against a bcrypt or Better Auth scrypt hash
// using the service's concurrency limiter and target bcrypt cost.
func (s *Service) VerifyPassword(ctx context.Context, plain, storedHash string) (PasswordMatch, error) {
	return verifyPasswordWithSem(ctx, plain, storedHash, s.cfg.BcryptCost, s.sem)
}

// HashPassword hashes plain with bcrypt using the service's configured cost.
func (s *Service) HashPassword(plain string) (string, error) {
	return HashBcrypt(plain, s.cfg.BcryptCost)
}

// ExtractSessionToken verifies and returns the Better Auth session token from r.
func (s *Service) ExtractSessionToken(r *http.Request) (token, cookieName string, ok bool) {
	return ExtractSessionToken(r, s.cfg.CookiePrefix, s.cfg.Secret)
}

// NewSessionCookie creates a signed Better Auth session cookie (percent-encoded
// for net/http http.SetCookie) using the service's prefix, secret, and
// SecureCookies default. For go.laravel.com/web Response.WithCookie, use
// NewSessionCookieRaw instead to avoid double-encoding `%3D` into `%253D`.
func (s *Service) NewSessionCookie(token string, opts CookieOptions) *http.Cookie {
	if !opts.Secure && s.cfg.SecureCookies {
		opts.Secure = true
	}
	return NewSessionCookie(s.cfg.CookiePrefix, token, s.cfg.Secret, opts)
}

// NewSessionCookieRaw creates a signed Better Auth session cookie with an
// unencoded `<token>.<base64HMAC>` value intended for go.laravel.com/web
// Response.WithCookie (which percent-encodes cookie values once automatically).
func (s *Service) NewSessionCookieRaw(token string, opts CookieOptions) *http.Cookie {
	if !opts.Secure && s.cfg.SecureCookies {
		opts.Secure = true
	}
	return NewSessionCookieRaw(s.cfg.CookiePrefix, token, s.cfg.Secret, opts)
}

// ClearSessionCookie builds an expired cookie clearing the session cookie.
func (s *Service) ClearSessionCookie(opts CookieOptions) *http.Cookie {
	if !opts.Secure && s.cfg.SecureCookies {
		opts.Secure = true
	}
	return ClearSessionCookie(s.cfg.CookiePrefix, opts)
}
