package betterauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// MaxCookieAge is the 400-day browser maximum cookie lifetime enforced by Better Auth.
const MaxCookieAge = 400 * 24 * time.Hour

// CookieOptions configures Better Auth session cookie attributes.
type CookieOptions struct {
	Path     string
	Domain   string
	MaxAge   time.Duration
	Secure   bool
	HttpOnly *bool
	SameSite http.SameSite
}

// SessionCookieNames returns the secure and plain Better Auth session cookie
// names for prefix (e.g. "__Secure-tinkerer-club.session_token" and
// "tinkerer-club.session_token"). Defaults prefix to "better-auth" when empty.
func SessionCookieNames(prefix string) (secureName, plainName string) {
	p := strings.TrimSpace(prefix)
	if p == "" {
		p = DefaultCookiePrefix
	}
	plainName = p + ".session_token"
	secureName = "__Secure-" + plainName
	return secureName, plainName
}

// MakeSignature computes Better Auth / better-call's exact HMAC-SHA256 standard
// base64 signature (always 44 characters ending with '=').
func MakeSignature(value, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(value))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// SignCookieValueRaw returns `<value>.<base64HMAC>` without percent-encoding.
// Returns an empty string if value or secret is empty (fail closed).
func SignCookieValueRaw(value, secret string) string {
	if value == "" || secret == "" {
		return ""
	}
	return value + "." + MakeSignature(value, secret)
}

// SignCookieValue signs value using Better Auth / better-call's exact format:
// `encodeURIComponent(value + "." + base64(HMAC-SHA256(secret, value)))`.
// Returns an empty string if value or secret is empty (fail closed).
func SignCookieValue(value, secret string) string {
	raw := SignCookieValueRaw(value, secret)
	if raw == "" {
		return ""
	}
	return EncodeURIComponent(raw)
}

// VerifyCookieValue decodes and verifies a Better Auth / better-call signed
// cookie value (either raw `<token>.<base64Sig>` or single percent-encoded
// `<token>.<base64Sig%3D>`) using constant-time HMAC-SHA256 comparison. Returns
// the unsigned token value and true on success.
func VerifyCookieValue(rawCookieValue, secret string) (string, bool) {
	if rawCookieValue == "" || secret == "" {
		return "", false
	}

	// Strip optional surrounding quotes as better-call's parseCookies does.
	val := strings.TrimSpace(rawCookieValue)
	if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
		val = val[1 : len(val)-1]
	}

	// Try raw `<token>.<base64Sig>` first (e.g. already unescaped by
	// go.laravel.com/web's Request.Cookie or direct raw cookie callers).
	if token, ok := verifySignedPair(val, secret); ok {
		return token, true
	}

	// Mirror JS decodeURIComponent: single percent-decode WITHOUT turning '+'
	// into ' ' (base64 signatures legitimately contain '+').
	if strings.ContainsRune(val, '%') {
		if decoded, err := url.PathUnescape(val); err == nil && decoded != val {
			if token, ok := verifySignedPair(decoded, secret); ok {
				return token, true
			}
		}
	}

	return "", false
}

func verifySignedPair(decoded, secret string) (string, bool) {
	dot := strings.LastIndexByte(decoded, '.')
	if dot < 1 {
		return "", false
	}
	signedValue := decoded[:dot]
	sig := decoded[dot+1:]

	// Exact better-call check: 44-char standard base64 ending in '='.
	if len(sig) != 44 || !strings.HasSuffix(sig, "=") {
		return "", false
	}
	providedMAC, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || len(providedMAC) != sha256.Size {
		return "", false
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signedValue))
	expectedMAC := mac.Sum(nil)

	if !hmac.Equal(providedMAC, expectedMAC) {
		return "", false
	}
	return signedValue, true
}

// ExtractSignedCookie reads and verifies a named Better Auth signed cookie from r.
// If multiple cookies with the same name exist in the Cookie header, the first
// cookie with a valid signature wins.
func ExtractSignedCookie(r *http.Request, name, secret string) (string, bool) {
	if r == nil || name == "" || secret == "" {
		return "", false
	}
	for _, c := range r.Cookies() {
		if c.Name != name {
			continue
		}
		if token, ok := VerifyCookieValue(c.Value, secret); ok {
			return token, true
		}
	}
	return "", false
}

// ExtractSessionToken extracts and verifies the Better Auth session token from r,
// checking `__Secure-<prefix>.session_token` first and then `<prefix>.session_token`.
func ExtractSessionToken(r *http.Request, prefix, secret string) (token, cookieName string, ok bool) {
	if r == nil || secret == "" {
		return "", "", false
	}
	secureName, plainName := SessionCookieNames(prefix)
	if tok, valid := ExtractSignedCookie(r, secureName, secret); valid {
		return tok, secureName, true
	}
	if tok, valid := ExtractSignedCookie(r, plainName, secret); valid {
		return tok, plainName, true
	}
	return "", "", false
}

func buildSessionCookie(prefix, value string, opts CookieOptions) *http.Cookie {
	secureName, plainName := SessionCookieNames(prefix)
	name := plainName
	if opts.Secure {
		name = secureName
	}

	path := opts.Path
	if path == "" {
		path = "/"
	}
	httpOnly := true
	if opts.HttpOnly != nil {
		httpOnly = *opts.HttpOnly
	}
	sameSite := opts.SameSite
	if sameSite == 0 {
		sameSite = http.SameSiteLaxMode
	}

	maxAge := opts.MaxAge
	if maxAge <= 0 {
		maxAge = 7 * 24 * time.Hour
	}
	if maxAge > MaxCookieAge {
		maxAge = MaxCookieAge
	}
	maxAgeSecs := int(maxAge / time.Second)

	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		Domain:   opts.Domain,
		MaxAge:   maxAgeSecs,
		Expires:  time.Now().UTC().Add(time.Duration(maxAgeSecs) * time.Second),
		Secure:   opts.Secure,
		HttpOnly: httpOnly,
		SameSite: sameSite,
	}
}

// NewSessionCookie builds an *http.Cookie signed in Better Auth's exact wire
// format (percent-encoded via EncodeURIComponent). Use this with net/http's
// http.SetCookie, which writes cookie.Value verbatim.
//
// IMPORTANT: When attaching a session cookie to a go.laravel.com/web
// *web.Response via Response.WithCookie, use NewSessionCookieRaw instead —
// Laravel's HTTP kernel automatically percent-encodes outgoing cookie values
// via cookie.Escape, which would otherwise double-encode `%3D` into `%253D`.
func NewSessionCookie(prefix, token, secret string, opts CookieOptions) *http.Cookie {
	return buildSessionCookie(prefix, SignCookieValue(token, secret), opts)
}

// NewSessionCookieRaw builds a signed Better Auth *http.Cookie whose Value is
// the unencoded `<token>.<base64HMAC>` string. Use this with go.laravel.com/web
// Response.WithCookie, which percent-encodes cookie.Value once when writing the
// Set-Cookie header so the wire format matches Better Auth (`%3D`, never `%253D`).
func NewSessionCookieRaw(prefix, token, secret string, opts CookieOptions) *http.Cookie {
	return buildSessionCookie(prefix, SignCookieValueRaw(token, secret), opts)
}

// ClearSessionCookie builds an expired *http.Cookie that clears the Better Auth
// session cookie for prefix.
func ClearSessionCookie(prefix string, opts CookieOptions) *http.Cookie {
	secureName, plainName := SessionCookieNames(prefix)
	name := plainName
	if opts.Secure {
		name = secureName
	}
	path := opts.Path
	if path == "" {
		path = "/"
	}
	httpOnly := true
	if opts.HttpOnly != nil {
		httpOnly = *opts.HttpOnly
	}
	sameSite := opts.SameSite
	if sameSite == 0 {
		sameSite = http.SameSiteLaxMode
	}
	return &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     path,
		Domain:   opts.Domain,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		Secure:   opts.Secure,
		HttpOnly: httpOnly,
		SameSite: sameSite,
	}
}

// EncodeURIComponent matches ECMAScript's encodeURIComponent byte-for-byte.
// Unescaped set: A-Z a-z 0-9 - _ . ! ~ * ' ( )
func EncodeURIComponent(s string) string {
	const upperHex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '!' || c == '~' || c == '*' || c == '\'' || c == '(' || c == ')' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&0x0F])
		}
	}
	return b.String()
}
