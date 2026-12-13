package betterauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/text/unicode/norm"
)

const (
	// Better Auth / @better-auth/utils scrypt parameters.
	ScryptN      = 16384
	ScryptR      = 16
	ScryptP      = 1
	ScryptKeyLen = 64

	// MaxLegacyPasswordBytes bounds password inputs before running KDFs.
	MaxLegacyPasswordBytes = 1024
	// MaxBcryptPasswordBytes is bcrypt's 72-byte input ceiling.
	MaxBcryptPasswordBytes = 72
	// DefaultMaxConcurrentScrypt caps simultaneous memory-heavy scrypt runs.
	DefaultMaxConcurrentScrypt = 4
	// APIKeyHashLen is the length of unpadded base64url SHA-256 (43 chars).
	APIKeyHashLen = 43

	maxSaltBytes    = 128
	scryptHexKeyLen = ScryptKeyLen * 2
)

var (
	ErrPasswordTooLong   = statusError{code: http.StatusUnprocessableEntity, msg: "betterauth: password exceeds maximum allowed length"}
	ErrInvalidScryptHash = statusError{code: http.StatusUnprocessableEntity, msg: "betterauth: invalid scrypt hash or salt"}
	ErrScryptOverloaded  = statusError{code: http.StatusServiceUnavailable, msg: "betterauth: password verification capacity exceeded"}
)

type statusError struct {
	code int
	msg  string
}

func (e statusError) Error() string   { return e.msg }
func (e statusError) StatusCode() int { return e.code }

var (
	defaultSemOnce sync.Once
	defaultSem     chan struct{}
)

func getDefaultScryptSem() chan struct{} {
	defaultSemOnce.Do(func() {
		defaultSem = make(chan struct{}, DefaultMaxConcurrentScrypt)
	})
	return defaultSem
}

// PasswordMatch represents the result of verifying a plaintext password against
// either a bcrypt hash or a Better Auth scrypt hash.
type PasswordMatch struct {
	// Matched is true when the plaintext password matches the stored hash.
	Matched bool
	// NeedsRehash is true when Matched is true and the stored hash should be
	// replaced with UpgradedHash (e.g. lazy upgrade from Better Auth scrypt to
	// bcrypt, or bcrypt cost bump).
	NeedsRehash bool
	// UpgradedHash holds the freshly generated bcrypt hash when NeedsRehash is true.
	UpgradedHash string
}

// String redacts hash material if PasswordMatch is ever formatted.
func (m PasswordMatch) String() string {
	return fmt.Sprintf("PasswordMatch{Matched:%t, NeedsRehash:%t}", m.Matched, m.NeedsRehash)
}

// NormalizePasswordNFKC applies Unicode NFKC normalization matching Better Auth's
// `password.normalize("NFKC")`.
func NormalizePasswordNFKC(plain string) string {
	return norm.NFKC.String(plain)
}

// SHA256HashDigest computes the lowercase hex SHA-256 digest of a password hash.
func SHA256HashDigest(passwordHash string) string {
	sum := sha256.Sum256([]byte(passwordHash))
	return hex.EncodeToString(sum[:])
}

// IsBcryptHash reports whether storedHash starts with $2a$, $2b$, or $2y$.
func IsBcryptHash(storedHash string) bool {
	return strings.HasPrefix(storedHash, "$2a$") ||
		strings.HasPrefix(storedHash, "$2b$") ||
		strings.HasPrefix(storedHash, "$2y$")
}

// IsBetterAuthScryptHash reports whether storedHash matches Better Auth's
// `<salt>:<128-hex-chars>` scrypt format.
func IsBetterAuthScryptHash(storedHash string) bool {
	_, _, ok := parseBetterAuthScrypt(storedHash)
	return ok
}

func parseBetterAuthScrypt(storedHash string) (salt string, expected [ScryptKeyLen]byte, ok bool) {
	salt, keyHex, found := strings.Cut(storedHash, ":")
	if !found || salt == "" || len(salt) > maxSaltBytes {
		return "", expected, false
	}
	for i := 0; i < len(salt); i++ {
		b := salt[i]
		if b > 0x7E || b <= 0x20 {
			return "", expected, false
		}
	}
	if len(keyHex) != scryptHexKeyLen {
		return "", expected, false
	}
	n, err := hex.Decode(expected[:], []byte(keyHex))
	if err != nil || n != ScryptKeyLen {
		return "", expected, false
	}
	return salt, expected, true
}

func deriveBetterAuthScrypt(plain, salt string) ([]byte, error) {
	normalized := NormalizePasswordNFKC(plain)
	// Better Auth passes the hex salt string directly as UTF-8 bytes.
	return scrypt.Key([]byte(normalized), []byte(salt), ScryptN, ScryptR, ScryptP, ScryptKeyLen)
}

// HashScrypt produces a Better Auth-compatible `<salt>:<128-hex-chars>` scrypt
// hash using exact Better Auth parameters (N=16384, r=16, p=1, dkLen=64, NFKC).
func HashScrypt(plain, salt string) (string, error) {
	return HashScryptContext(context.Background(), plain, salt)
}

// HashScryptContext is like HashScrypt but respects ctx cancellation while
// waiting for a concurrency semaphore slot.
func HashScryptContext(ctx context.Context, plain, salt string) (string, error) {
	return hashScryptWithSem(ctx, plain, salt, getDefaultScryptSem())
}

func hashScryptWithSem(ctx context.Context, plain, salt string, sem chan struct{}) (string, error) {
	if len(plain) > MaxLegacyPasswordBytes {
		return "", ErrPasswordTooLong
	}
	if salt == "" || len(salt) > maxSaltBytes {
		return "", ErrInvalidScryptHash
	}
	for i := 0; i < len(salt); i++ {
		b := salt[i]
		if b == ':' || b > 0x7E || b <= 0x20 {
			return "", ErrInvalidScryptHash
		}
	}
	if sem == nil {
		sem = getDefaultScryptSem()
	}
	if ctx == nil {
		ctx = context.Background()
	}

	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		return "", fmt.Errorf("%w: %v", ErrScryptOverloaded, ctx.Err())
	}

	dk, err := deriveBetterAuthScrypt(plain, salt)
	if err != nil {
		return "", fmt.Errorf("betterauth: scrypt derivation: %w", err)
	}
	return salt + ":" + hex.EncodeToString(dk), nil
}

// HashScryptRandom generates a 16-byte CSPRNG hex salt (32 hex chars, matching
// Better Auth's randomBytes(16).toString("hex")) and hashes plain with scrypt.
func HashScryptRandom(plain string) (string, error) {
	return HashScryptRandomContext(context.Background(), plain)
}

// HashScryptRandomContext is like HashScryptRandom but respects ctx cancellation
// while waiting for a concurrency semaphore slot.
func HashScryptRandomContext(ctx context.Context, plain string) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("betterauth: generate salt: %w", err)
	}
	return HashScryptContext(ctx, plain, hex.EncodeToString(raw[:]))
}

// VerifyScrypt verifies plain against a Better Auth `<salt>:<128-hex-chars>`
// scrypt hash in constant time using the default concurrency semaphore.
func VerifyScrypt(ctx context.Context, plain, storedHash string) (bool, error) {
	return verifyScryptWithSem(ctx, plain, storedHash, getDefaultScryptSem())
}

func verifyScryptWithSem(ctx context.Context, plain, storedHash string, sem chan struct{}) (bool, error) {
	if len(plain) > MaxLegacyPasswordBytes {
		return false, ErrPasswordTooLong
	}
	if plain == "" {
		return false, nil
	}
	salt, expected, ok := parseBetterAuthScrypt(storedHash)
	if !ok {
		return false, nil
	}
	if sem == nil {
		sem = getDefaultScryptSem()
	}
	if ctx == nil {
		ctx = context.Background()
	}

	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		return false, fmt.Errorf("%w: %v", ErrScryptOverloaded, ctx.Err())
	}

	dk, err := deriveBetterAuthScrypt(plain, salt)
	if err != nil {
		return false, fmt.Errorf("betterauth: scrypt verification: %w", err)
	}
	return subtle.ConstantTimeCompare(dk, expected[:]) == 1, nil
}

// HashBcrypt hashes plain using bcrypt at the given cost (defaults to
// bcrypt.DefaultCost if cost <= 0), rejecting inputs over 72 bytes to prevent
// silent truncation.
func HashBcrypt(plain string, cost int) (string, error) {
	if len(plain) > MaxBcryptPasswordBytes {
		return "", ErrPasswordTooLong
	}
	if cost <= 0 {
		cost = bcrypt.DefaultCost
	}
	hashed, err := bcrypt.GenerateFromPassword([]byte(plain), cost)
	if err != nil {
		return "", fmt.Errorf("betterauth: bcrypt hash: %w", err)
	}
	return string(hashed), nil
}

// MakePlaceholderBcrypt generates an unguessable random bcrypt hash placeholder
// for imported accounts whose legacy scrypt hash lives in a separate table.
func MakePlaceholderBcrypt(cost int) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("betterauth: random placeholder: %w", err)
	}
	return HashBcrypt(base64.RawURLEncoding.EncodeToString(raw[:]), cost)
}

// VerifyPassword verifies plain against either a bcrypt hash ($2a$/$2b$/$2y$) or
// a Better Auth scrypt hash (<salt>:<128-hex-chars>).
//
// When a Better Auth scrypt hash matches (and its NFKC form fits within bcrypt's
// 72-byte limit) or an existing bcrypt hash has a cost different from targetCost,
// PasswordMatch.NeedsRehash is true and UpgradedHash contains the fresh bcrypt
// hash ready to persist for lazy migration.
func VerifyPassword(ctx context.Context, plain, storedHash string, targetBcryptCost int) (PasswordMatch, error) {
	return verifyPasswordWithSem(ctx, plain, storedHash, targetBcryptCost, getDefaultScryptSem())
}

func verifyPasswordWithSem(ctx context.Context, plain, storedHash string, targetBcryptCost int, sem chan struct{}) (PasswordMatch, error) {
	return verifyPasswordWithOptions(ctx, plain, storedHash, targetBcryptCost, sem, true)
}

func verifyPasswordWithOptions(ctx context.Context, plain, storedHash string, targetBcryptCost int, sem chan struct{}, generateUpgrade bool) (PasswordMatch, error) {
	if len(plain) > MaxLegacyPasswordBytes {
		return PasswordMatch{}, ErrPasswordTooLong
	}
	if plain == "" || storedHash == "" {
		return PasswordMatch{}, nil
	}
	if targetBcryptCost <= 0 {
		targetBcryptCost = bcrypt.DefaultCost
	}

	normalized := NormalizePasswordNFKC(plain)

	if IsBcryptHash(storedHash) {
		return verifyBcryptWithOptions(plain, normalized, storedHash, targetBcryptCost, generateUpgrade)
	}

	if IsBetterAuthScryptHash(storedHash) {
		matched, err := verifyScryptWithSem(ctx, plain, storedHash, sem)
		if err != nil {
			return PasswordMatch{}, err
		}
		if !matched {
			return PasswordMatch{}, nil
		}
		if generateUpgrade && len(normalized) <= MaxBcryptPasswordBytes {
			upgraded, err := HashBcrypt(normalized, targetBcryptCost)
			if err != nil {
				return PasswordMatch{}, err
			}
			return PasswordMatch{
				Matched:      true,
				NeedsRehash:  true,
				UpgradedHash: upgraded,
			}, nil
		}
		// Exceeds bcrypt's 72-byte limit or upgrade disabled; accept match without hashing.
		return PasswordMatch{Matched: true}, nil
	}

	return PasswordMatch{}, nil
}

func verifyBcryptWithOptions(plain, normalized, storedHash string, targetCost int, generateUpgrade bool) (PasswordMatch, error) {
	if len(normalized) > MaxBcryptPasswordBytes && len(plain) > MaxBcryptPasswordBytes {
		return PasswordMatch{}, ErrPasswordTooLong
	}

	// Go's bcrypt accepts $2a$, $2b$, $2y$ transparently.
	matchedInput := ""
	if len(normalized) <= MaxBcryptPasswordBytes && bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(normalized)) == nil {
		matchedInput = normalized
	} else if normalized != plain && len(plain) <= MaxBcryptPasswordBytes && bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(plain)) == nil {
		matchedInput = plain
	} else {
		return PasswordMatch{}, nil
	}

	if generateUpgrade {
		currentCost, err := bcrypt.Cost([]byte(storedHash))
		if err == nil && currentCost != targetCost {
			upgraded, err := HashBcrypt(matchedInput, targetCost)
			if err != nil {
				return PasswordMatch{}, err
			}
			return PasswordMatch{
				Matched:      true,
				NeedsRehash:  true,
				UpgradedHash: upgraded,
			}, nil
		}
	}

	return PasswordMatch{Matched: true}, nil
}

// HashAPIKey hashes a raw API key identically to Better Auth's @better-auth/api-key
// defaultKeyHasher: base64url_no_pad(SHA-256(utf8(raw))).
func HashAPIKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// IsCanonicalAPIKeyHash reports whether storedHash is a canonical 43-char
// unpadded base64url encoding of a 32-byte SHA-256 digest.
func IsCanonicalAPIKeyHash(storedHash string) bool {
	if len(storedHash) != APIKeyHashLen {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(storedHash)
	if err != nil || len(decoded) != 32 {
		return false
	}
	return base64.RawURLEncoding.EncodeToString(decoded) == storedHash
}

// VerifyAPIKey verifies raw against a Better Auth stored API key hash in
// constant time.
func VerifyAPIKey(raw, storedHash string) bool {
	if raw == "" || len(storedHash) != APIKeyHashLen {
		return false
	}
	computed := HashAPIKey(raw)
	return subtle.ConstantTimeCompare([]byte(computed), []byte(storedHash)) == 1
}

// IsOverloaded reports whether err indicates scrypt concurrency capacity exhaustion.
func IsOverloaded(err error) bool {
	return errors.Is(err, ErrScryptOverloaded)
}
