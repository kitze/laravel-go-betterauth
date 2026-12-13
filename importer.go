package betterauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// ErrInvalidImportRecord signals that a source record failed validation and may
// be skipped when ImportConfig.SkipInvalid is true. Infrastructure errors (DB
// connectivity, timeouts, context cancellation) must never wrap this sentinel.
var ErrInvalidImportRecord = errors.New("betterauth: invalid import record")

const (
	maxIDBytes         = 128
	maxEmailBytes      = 254
	maxNameBytes       = 255
	maxURLBytes        = 2048
	maxWarningRefBytes = 64
	maxReportWarnings  = 500
)

// LenientBool unmarshals JSON booleans, 0/1 integers, boolean strings, or null.
type LenientBool struct {
	Set   bool
	Value bool
}

func (b *LenientBool) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		b.Set = false
		b.Value = false
		return nil
	}
	var rawBool bool
	if err := json.Unmarshal(data, &rawBool); err == nil {
		b.Set = true
		b.Value = rawBool
		return nil
	}
	var rawInt int64
	if err := json.Unmarshal(data, &rawInt); err == nil {
		switch rawInt {
		case 0:
			b.Set = true
			b.Value = false
			return nil
		case 1:
			b.Set = true
			b.Value = true
			return nil
		default:
			return fmt.Errorf("betterauth: expected 0 or 1 for boolean, got %d", rawInt)
		}
	}
	var rawStr string
	if err := json.Unmarshal(data, &rawStr); err == nil {
		switch strings.ToLower(strings.TrimSpace(rawStr)) {
		case "true", "1", "t", "yes":
			b.Set = true
			b.Value = true
			return nil
		case "false", "0", "f", "no", "":
			b.Set = true
			b.Value = false
			return nil
		default:
			return fmt.Errorf("betterauth: invalid boolean string %q", rawStr)
		}
	}
	return fmt.Errorf("betterauth: invalid boolean value %s", trimmed)
}

// LenientTimestamp unmarshals ISO-8601 strings, Unix epoch seconds/ms integers,
// or null into an RFC3339 UTC timestamp string.
type LenientTimestamp string

func (ts *LenientTimestamp) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*ts = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			*ts = ""
			return nil
		}
		for _, layout := range []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02T15:04:05.999999999",
			"2006-01-02 15:04:05.999999999",
			"2006-01-02 15:04:05",
			"2006-01-02",
		} {
			if parsed, perr := time.Parse(layout, s); perr == nil {
				*ts = LenientTimestamp(parsed.UTC().Format(time.RFC3339Nano))
				return nil
			}
		}
		return fmt.Errorf("betterauth: invalid timestamp string %q", s)
	}
	var n int64
	if err := json.Unmarshal(data, &n); err == nil {
		var t time.Time
		// Threshold 10_000_000_000 covers Unix milliseconds from 1970-04-26 onwards
		// (including historical pre-2001 ms timestamps like 946684800000) while
		// preserving Unix seconds up to year 2286.
		if n >= 10_000_000_000 || n <= -10_000_000_000 {
			t = time.UnixMilli(n).UTC()
		} else {
			t = time.Unix(n, 0).UTC()
		}
		*ts = LenientTimestamp(t.Format(time.RFC3339Nano))
		return nil
	}
	return fmt.Errorf("betterauth: invalid timestamp %s", trimmed)
}

// ExportUserRecord represents a Better Auth / Prisma user export row.
type ExportUserRecord struct {
	ID              string
	Email           string
	EmailVerified   bool
	Name            string
	Image           string
	Role            string
	Plan            string
	Banned          bool
	PolarCustomerID string
	PolarExternalID string
	CreatedAt       string
	UpdatedAt       string
}

func (u *ExportUserRecord) UnmarshalJSON(data []byte) error {
	var raw struct {
		ID              string           `json:"id"`
		LegacyID        string           `json:"legacyId"`
		LegacyIDSnake   string           `json:"legacy_id"`
		Email           string           `json:"email"`
		EmailVerified   LenientBool      `json:"emailVerified"`
		EmailVerSnake   LenientBool      `json:"email_verified"`
		Name            string           `json:"name"`
		Image           string           `json:"image"`
		AvatarURL       string           `json:"avatarUrl"`
		AvatarURLSnake  string           `json:"avatar_url"`
		Role            string           `json:"role"`
		Plan            string           `json:"plan"`
		Banned          LenientBool      `json:"banned"`
		PolarCustomerID string           `json:"polarCustomerId"`
		PolarCustSnake  string           `json:"polar_customer_id"`
		PolarExternalID string           `json:"polarExternalId"`
		PolarExtSnake   string           `json:"polar_external_id"`
		CreatedAt       LenientTimestamp `json:"createdAt"`
		CreatedAtSnake  LenientTimestamp `json:"created_at"`
		UpdatedAt       LenientTimestamp `json:"updatedAt"`
		UpdatedAtSnake  LenientTimestamp `json:"updated_at"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*u = ExportUserRecord{}
	u.ID = firstNonEmpty(raw.ID, raw.LegacyID, raw.LegacyIDSnake)
	u.Email = raw.Email
	if raw.EmailVerified.Set {
		u.EmailVerified = raw.EmailVerified.Value
	} else {
		u.EmailVerified = raw.EmailVerSnake.Value
	}
	u.Name = raw.Name
	u.Image = firstNonEmpty(raw.Image, raw.AvatarURL, raw.AvatarURLSnake)
	u.Role = raw.Role
	u.Plan = raw.Plan
	u.Banned = raw.Banned.Value
	u.PolarCustomerID = firstNonEmpty(raw.PolarCustomerID, raw.PolarCustSnake)
	u.PolarExternalID = firstNonEmpty(raw.PolarExternalID, raw.PolarExtSnake)
	u.CreatedAt = firstNonEmpty(string(raw.CreatedAt), string(raw.CreatedAtSnake))
	u.UpdatedAt = firstNonEmpty(string(raw.UpdatedAt), string(raw.UpdatedAtSnake))
	return nil
}

// ExportAccountRecord represents a Better Auth account row.
type ExportAccountRecord struct {
	ID           string
	UserID       string
	AccountID    string
	ProviderID   string
	Password     string
	AccessToken  string
	RefreshToken string
	IDToken      string
	Scope        string
	CreatedAt    string
}

func (a *ExportAccountRecord) UnmarshalJSON(data []byte) error {
	var raw struct {
		ID             string           `json:"id"`
		UserID         string           `json:"userId"`
		UserIDSnake    string           `json:"user_id"`
		AccountID      string           `json:"accountId"`
		AccountIDSnake string           `json:"account_id"`
		ProviderID     string           `json:"providerId"`
		ProviderSnake  string           `json:"provider_id"`
		Password       string           `json:"password"`
		AccessToken    string           `json:"accessToken"`
		AccessSnake    string           `json:"access_token"`
		RefreshToken   string           `json:"refreshToken"`
		RefreshSnake   string           `json:"refresh_token"`
		IDToken        string           `json:"idToken"`
		IDTokenSnake   string           `json:"id_token"`
		Scope          string           `json:"scope"`
		CreatedAt      LenientTimestamp `json:"createdAt"`
		CreatedAtSnake LenientTimestamp `json:"created_at"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*a = ExportAccountRecord{}
	a.ID = raw.ID
	a.UserID = firstNonEmpty(raw.UserID, raw.UserIDSnake)
	a.AccountID = firstNonEmpty(raw.AccountID, raw.AccountIDSnake)
	a.ProviderID = firstNonEmpty(raw.ProviderID, raw.ProviderSnake)
	a.Password = raw.Password
	a.AccessToken = firstNonEmpty(raw.AccessToken, raw.AccessSnake)
	a.RefreshToken = firstNonEmpty(raw.RefreshToken, raw.RefreshSnake)
	a.IDToken = firstNonEmpty(raw.IDToken, raw.IDTokenSnake)
	a.Scope = raw.Scope
	a.CreatedAt = firstNonEmpty(string(raw.CreatedAt), string(raw.CreatedAtSnake))
	return nil
}

// ExportAPIKeyRecord represents a Better Auth apikey row.
type ExportAPIKeyRecord struct {
	ID                    string
	UserID                string
	Name                  string
	Start                 string
	Prefix                string
	Key                   string
	Enabled               LenientBool
	RateLimitEnabled      LenientBool
	RateLimitMax          *int
	RateLimitTimeWindowMS *int64
	RequestCount          int64
	Remaining             *int64
	ExpiresAt             string
	Permissions           json.RawMessage
}

func (k *ExportAPIKeyRecord) UnmarshalJSON(data []byte) error {
	var raw struct {
		ID                    string           `json:"id"`
		UserID                string           `json:"userId"`
		UserIDSnake           string           `json:"user_id"`
		Name                  string           `json:"name"`
		Start                 string           `json:"start"`
		Prefix                string           `json:"prefix"`
		Key                   string           `json:"key"`
		KeyHash               string           `json:"keyHash"`
		KeyHashSnake          string           `json:"key_hash"`
		Enabled               LenientBool      `json:"enabled"`
		RateLimitEnabled      LenientBool      `json:"rateLimitEnabled"`
		RateLimitEnabledSnake LenientBool      `json:"rate_limit_enabled"`
		RateLimitMax          *int             `json:"rateLimitMax"`
		RateLimitMaxSnake     *int             `json:"rate_limit_max"`
		RateLimitWindow       *int64           `json:"rateLimitTimeWindow"`
		RateLimitWindowSnake  *int64           `json:"rate_limit_time_window"`
		RequestCount          *int64           `json:"requestCount"`
		RequestCountSnake     *int64           `json:"request_count"`
		Remaining             *int64           `json:"remaining"`
		ExpiresAt             LenientTimestamp `json:"expiresAt"`
		ExpiresAtSnake        LenientTimestamp `json:"expires_at"`
		Permissions           json.RawMessage  `json:"permissions"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*k = ExportAPIKeyRecord{}
	k.ID = raw.ID
	k.UserID = firstNonEmpty(raw.UserID, raw.UserIDSnake)
	k.Name = raw.Name
	k.Start = raw.Start
	k.Prefix = raw.Prefix
	k.Key = firstNonEmpty(raw.Key, raw.KeyHash, raw.KeyHashSnake)
	k.Enabled = raw.Enabled
	if raw.RateLimitEnabled.Set {
		k.RateLimitEnabled = raw.RateLimitEnabled
	} else {
		k.RateLimitEnabled = raw.RateLimitEnabledSnake
	}
	if raw.RateLimitMax != nil {
		k.RateLimitMax = raw.RateLimitMax
	} else {
		k.RateLimitMax = raw.RateLimitMaxSnake
	}
	if raw.RateLimitWindow != nil {
		k.RateLimitTimeWindowMS = raw.RateLimitWindow
	} else {
		k.RateLimitTimeWindowMS = raw.RateLimitWindowSnake
	}
	if raw.RequestCount != nil {
		k.RequestCount = *raw.RequestCount
	} else if raw.RequestCountSnake != nil {
		k.RequestCount = *raw.RequestCountSnake
	}
	k.Remaining = raw.Remaining
	k.ExpiresAt = firstNonEmpty(string(raw.ExpiresAt), string(raw.ExpiresAtSnake))
	k.Permissions = raw.Permissions
	return nil
}

// ExportTodoRecord represents an application Prisma todo export row.
type ExportTodoRecord struct {
	ID          string
	UserID      string
	Title       string
	Description string
	Completed   bool
	Priority    string
	DueDate     string
	CreatedAt   string
	UpdatedAt   string
}

func (t *ExportTodoRecord) UnmarshalJSON(data []byte) error {
	var raw struct {
		ID             string           `json:"id"`
		UserID         string           `json:"userId"`
		UserIDSnake    string           `json:"user_id"`
		Title          string           `json:"title"`
		Description    string           `json:"description"`
		Completed      LenientBool      `json:"completed"`
		Done           LenientBool      `json:"done"`
		Priority       string           `json:"priority"`
		DueDate        LenientTimestamp `json:"dueDate"`
		DueDateSnake   LenientTimestamp `json:"due_date"`
		CreatedAt      LenientTimestamp `json:"createdAt"`
		CreatedAtSnake LenientTimestamp `json:"created_at"`
		UpdatedAt      LenientTimestamp `json:"updatedAt"`
		UpdatedAtSnake LenientTimestamp `json:"updated_at"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*t = ExportTodoRecord{}
	t.ID = raw.ID
	t.UserID = firstNonEmpty(raw.UserID, raw.UserIDSnake)
	t.Title = raw.Title
	t.Description = raw.Description
	if raw.Completed.Set {
		t.Completed = raw.Completed.Value
	} else {
		t.Completed = raw.Done.Value
	}
	t.Priority = raw.Priority
	t.DueDate = firstNonEmpty(string(raw.DueDate), string(raw.DueDateSnake))
	t.CreatedAt = firstNonEmpty(string(raw.CreatedAt), string(raw.CreatedAtSnake))
	t.UpdatedAt = firstNonEmpty(string(raw.UpdatedAt), string(raw.UpdatedAtSnake))
	return nil
}

// ExportUserSecretRecord represents a Prisma/ZTS encrypted user secret row.
type ExportUserSecretRecord struct {
	ID             string
	UserID         string
	Provider       string
	Name           string
	EncryptedValue string
	Last4          string
	CreatedAt      string
	UpdatedAt      string
}

func (s *ExportUserSecretRecord) UnmarshalJSON(data []byte) error {
	var raw struct {
		ID             string           `json:"id"`
		UserID         string           `json:"userId"`
		UserIDSnake    string           `json:"user_id"`
		Provider       string           `json:"provider"`
		Name           string           `json:"name"`
		EncryptedValue string           `json:"encryptedValue"`
		EncryptedSnake string           `json:"encrypted_value"`
		Ciphertext     string           `json:"ciphertext"`
		Last4          string           `json:"last4"`
		KeyLast4       string           `json:"keyLast4"`
		KeyLast4Snake  string           `json:"key_last4"`
		CreatedAt      LenientTimestamp `json:"createdAt"`
		CreatedAtSnake LenientTimestamp `json:"created_at"`
		UpdatedAt      LenientTimestamp `json:"updatedAt"`
		UpdatedAtSnake LenientTimestamp `json:"updated_at"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*s = ExportUserSecretRecord{}
	s.ID = raw.ID
	s.UserID = firstNonEmpty(raw.UserID, raw.UserIDSnake)
	s.Provider = raw.Provider
	s.Name = raw.Name
	s.EncryptedValue = firstNonEmpty(raw.EncryptedValue, raw.EncryptedSnake, raw.Ciphertext)
	s.Last4 = firstNonEmpty(raw.Last4, raw.KeyLast4, raw.KeyLast4Snake)
	s.CreatedAt = firstNonEmpty(string(raw.CreatedAt), string(raw.CreatedAtSnake))
	s.UpdatedAt = firstNonEmpty(string(raw.UpdatedAt), string(raw.UpdatedAtSnake))
	return nil
}

// ExportBundle is a complete Better Auth + Prisma JSON export payload.
type ExportBundle struct {
	Users       []ExportUserRecord
	Accounts    []ExportAccountRecord
	APIKeys     []ExportAPIKeyRecord
	Todos       []ExportTodoRecord
	UserSecrets []ExportUserSecretRecord
}

func (b *ExportBundle) UnmarshalJSON(data []byte) error {
	var raw struct {
		Users            []ExportUserRecord       `json:"users"`
		Accounts         []ExportAccountRecord    `json:"accounts"`
		APIKeys          []ExportAPIKeyRecord     `json:"apiKeys"`
		APIKeysSnake     []ExportAPIKeyRecord     `json:"api_keys"`
		Todos            []ExportTodoRecord       `json:"todos"`
		UserSecrets      []ExportUserSecretRecord `json:"userSecrets"`
		UserSecretsSnake []ExportUserSecretRecord `json:"user_secrets"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*b = ExportBundle{}
	b.Users = raw.Users
	b.Accounts = raw.Accounts
	b.APIKeys = mergeExportAPIKeys(raw.APIKeys, raw.APIKeysSnake)
	b.Todos = raw.Todos
	b.UserSecrets = mergeExportUserSecrets(raw.UserSecrets, raw.UserSecretsSnake)
	return nil
}

func mergeExportAPIKeys(primary, alias []ExportAPIKeyRecord) []ExportAPIKeyRecord {
	if len(primary) == 0 {
		return alias
	}
	if len(alias) == 0 {
		return primary
	}
	seen := make(map[string]struct{}, len(primary))
	out := make([]ExportAPIKeyRecord, 0, len(primary)+len(alias))
	for _, r := range primary {
		out = append(out, r)
		seen[r.ID+"\x00"+r.UserID+"\x00"+r.Key] = struct{}{}
	}
	for _, r := range alias {
		k := r.ID + "\x00" + r.UserID + "\x00" + r.Key
		if _, dup := seen[k]; !dup {
			seen[k] = struct{}{}
			out = append(out, r)
		}
	}
	return out
}

func mergeExportUserSecrets(primary, alias []ExportUserSecretRecord) []ExportUserSecretRecord {
	if len(primary) == 0 {
		return alias
	}
	if len(alias) == 0 {
		return primary
	}
	seen := make(map[string]struct{}, len(primary))
	out := make([]ExportUserSecretRecord, 0, len(primary)+len(alias))
	for _, r := range primary {
		out = append(out, r)
		seen[r.ID+"\x00"+r.UserID+"\x00"+r.Provider+"\x00"+r.EncryptedValue] = struct{}{}
	}
	for _, r := range alias {
		k := r.ID + "\x00" + r.UserID + "\x00" + r.Provider + "\x00" + r.EncryptedValue
		if _, dup := seen[k]; !dup {
			seen[k] = struct{}{}
			out = append(out, r)
		}
	}
	return out
}

// ParseExportBundle parses a Better Auth + Prisma JSON export payload.
func ParseExportBundle(data []byte) (*ExportBundle, error) {
	var bundle ExportBundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return nil, fmt.Errorf("betterauth: decode export bundle: %w", err)
	}
	return &bundle, nil
}

// ImportConfig controls normalization allowlists and import behavior.
type ImportConfig struct {
	AllowedRoles []string
	AllowedPlans []string
	DefaultRole  string
	DefaultPlan  string
	DryRun       bool
	SkipInvalid  bool
}

// DefaultImportConfig returns safe defaults for normalizing Better Auth exports.
func DefaultImportConfig() ImportConfig {
	return ImportConfig{
		AllowedRoles: []string{"user", "admin", "superadmin"},
		AllowedPlans: []string{"free", "pro", "lifetime"},
		DefaultRole:  "user",
		DefaultPlan:  "free",
		SkipInvalid:  true,
	}
}

func (c ImportConfig) normalizeRole(raw string) string {
	allowed := c.AllowedRoles
	if len(allowed) == 0 {
		allowed = []string{"user", "admin", "superadmin"}
	}
	fallback := c.DefaultRole
	if fallback == "" {
		fallback = "user"
	}
	lower := strings.ToLower(strings.TrimSpace(raw))
	if slices.Contains(allowed, lower) {
		return lower
	}
	return fallback
}

func (c ImportConfig) normalizePlan(raw string) string {
	allowed := c.AllowedPlans
	if len(allowed) == 0 {
		allowed = []string{"free", "pro", "lifetime"}
	}
	fallback := c.DefaultPlan
	if fallback == "" {
		fallback = "free"
	}
	lower := strings.ToLower(strings.TrimSpace(raw))
	if slices.Contains(allowed, lower) {
		return lower
	}
	return fallback
}

// NormalizedUser is a validated, deduplication-ready user record preserving
// LegacyID and PolarExternalID so Polar customer references stay intact.
type NormalizedUser struct {
	LegacyID        string
	PolarExternalID string
	PolarCustomerID string
	Email           string
	EmailVerified   bool
	Name            string
	AvatarURL       string
	Role            string
	Plan            string
	Banned          bool
	CreatedAt       string
	UpdatedAt       string
	ScryptHash      string
}

// NormalizedSocialAccount is a validated OAuth provider link.
type NormalizedSocialAccount struct {
	LegacyUserID   string
	Provider       string
	ProviderUserID string
}

// NormalizedAPIKey is a validated Better Auth API key preserving its policy.
type NormalizedAPIKey struct {
	ID                  string
	LegacyUserID        string
	Name                string
	Prefix              string
	Start               string
	KeyHash             string
	Enabled             bool
	RateLimitEnabled    bool
	RateLimitMax        *int
	RateLimitWindowSecs *int
	RequestCount        int64
	Remaining           *int64
	ExpiresAt           string
	Permissions         json.RawMessage
}

// NormalizedTodo is a validated application todo record linked by LegacyUserID.
type NormalizedTodo struct {
	ID           string
	LegacyUserID string
	Title        string
	Description  string
	Completed    bool
	Priority     string
	DueDate      string
	CreatedAt    string
	UpdatedAt    string
}

// NormalizedUserSecret is a validated encrypted user secret row.
type NormalizedUserSecret struct {
	ID             string
	LegacyUserID   string
	Provider       string
	Name           string
	EncryptedValue string
	Last4          string
	CreatedAt      string
	UpdatedAt      string
}

// NormalizedBundle holds validated records ready to persist into an application DB.
type NormalizedBundle struct {
	Users          []NormalizedUser
	SocialAccounts []NormalizedSocialAccount
	APIKeys        []NormalizedAPIKey
	Todos          []NormalizedTodo
	UserSecrets    []NormalizedUserSecret
}

// ImportReport summarizes normalization and persistence outcomes (never logs secrets).
type ImportReport struct {
	DryRun                  bool     `json:"dryRun"`
	UsersImported           int      `json:"usersImported"`
	UsersSkippedExisting    int      `json:"usersSkippedExisting"`
	UsersInvalid            int      `json:"usersInvalid"`
	LegacyHashesStored      int      `json:"legacyHashesStored"`
	LegacyHashesSkipped     int      `json:"legacyHashesSkipped"`
	InvalidCredentialHashes int      `json:"invalidCredentialHashes"`
	SocialAccountsImported  int      `json:"socialAccountsImported"`
	SocialAccountsSkipped   int      `json:"socialAccountsSkipped"`
	APIKeysImported         int      `json:"apiKeysImported"`
	APIKeysSkipped          int      `json:"apiKeysSkipped"`
	TodosImported           int      `json:"todosImported"`
	TodosSkipped            int      `json:"todosSkipped"`
	UserSecretsImported     int      `json:"userSecretsImported"`
	UserSecretsSkipped      int      `json:"userSecretsSkipped"`
	Warnings                []string `json:"warnings,omitempty"`
}

func (r *ImportReport) addWarning(msg string) {
	if len(r.Warnings) < maxReportWarnings {
		r.Warnings = append(r.Warnings, msg)
	}
}

// NormalizeEmail validates and lowercases an email address.
func NormalizeEmail(raw string) (string, bool) {
	normalized := strings.ToLower(strings.TrimSpace(raw))
	if normalized == "" || len(normalized) > maxEmailBytes {
		return "", false
	}
	for i := 0; i < len(normalized); i++ {
		if normalized[i] <= 0x20 || normalized[i] == 0x7F {
			return "", false
		}
	}
	local, domain, ok := strings.Cut(normalized, "@")
	if !ok || local == "" || domain == "" ||
		strings.ContainsRune(domain, '@') ||
		strings.HasPrefix(domain, ".") ||
		strings.HasSuffix(domain, ".") ||
		strings.Contains(domain, "..") ||
		!strings.ContainsRune(domain, '.') {
		return "", false
	}
	return normalized, true
}

// SanitizeAvatarURL validates an http/https avatar URL without credentials or
// control characters.
func SanitizeAvatarURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxURLBytes {
		return ""
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7F {
			return ""
		}
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && scheme != "http" {
		return ""
	}
	return trimmed
}

// NormalizeBundle validates and normalizes every entity in bundle.
func NormalizeBundle(cfg ImportConfig, bundle *ExportBundle) (*NormalizedBundle, *ImportReport) {
	report := &ImportReport{DryRun: cfg.DryRun}
	out := &NormalizedBundle{}
	if bundle == nil {
		return out, report
	}

	// 1. Index credential scrypt hashes (reject malformed or conflicting rows).
	credHashes := make(map[string]string)
	invalidCredUsers := make(map[string]struct{})
	for _, acc := range bundle.Accounts {
		if !strings.EqualFold(strings.TrimSpace(acc.ProviderID), "credential") {
			continue
		}
		uid := strings.TrimSpace(acc.UserID)
		if !isValidID(uid) {
			report.addWarning("Skipped credential row with invalid user_id '" + sanitizeWarningRef(uid) + "'")
			continue
		}
		pw := strings.TrimSpace(acc.Password)
		if pw == "" {
			continue
		}
		if !IsBetterAuthScryptHash(pw) {
			delete(credHashes, uid)
			if _, seen := invalidCredUsers[uid]; !seen {
				invalidCredUsers[uid] = struct{}{}
				report.InvalidCredentialHashes++
			}
			report.addWarning("Unrecognized or malformed credential hash for legacy user '" + sanitizeWarningRef(uid) + "'")
			continue
		}
		if _, bad := invalidCredUsers[uid]; bad {
			continue
		}
		if prev, exists := credHashes[uid]; exists && prev != pw {
			delete(credHashes, uid)
			invalidCredUsers[uid] = struct{}{}
			report.InvalidCredentialHashes++
			report.addWarning("Conflicting duplicate credential hashes for legacy user '" + sanitizeWarningRef(uid) + "'")
			continue
		}
		credHashes[uid] = pw
	}

	// 2. Normalize users preserving Polar external IDs (Better Auth user.id).
	seenUsers := make(map[string]struct{})
	seenEmails := make(map[string]struct{})
	for _, rec := range bundle.Users {
		legacyID := strings.TrimSpace(rec.ID)
		email, emailOK := NormalizeEmail(rec.Email)
		if !isValidID(legacyID) || !emailOK {
			report.UsersInvalid++
			report.addWarning("Skipped invalid user row '" + sanitizeWarningRef(legacyID) + "'")
			continue
		}
		if _, dup := seenUsers[legacyID]; dup {
			report.UsersSkippedExisting++
			continue
		}
		if _, dup := seenEmails[email]; dup {
			report.UsersSkippedExisting++
			report.addWarning("Skipped duplicate email for legacy user '" + sanitizeWarningRef(legacyID) + "'")
			continue
		}
		rawPolarExt := strings.TrimSpace(rec.PolarExternalID)
		var polarExtID string
		if rawPolarExt == "" {
			polarExtID = legacyID
		} else if !isValidID(rawPolarExt) {
			report.UsersInvalid++
			report.addWarning("Skipped user with invalid polar_external_id '" + sanitizeWarningRef(legacyID) + "'")
			continue
		} else {
			polarExtID = rawPolarExt
		}
		rawPolarCust := strings.TrimSpace(rec.PolarCustomerID)
		if rawPolarCust != "" && !isValidID(rawPolarCust) {
			report.UsersInvalid++
			report.addWarning("Skipped user with invalid polar_customer_id '" + sanitizeWarningRef(legacyID) + "'")
			continue
		}
		polarCustID := rawPolarCust
		seenUsers[legacyID] = struct{}{}
		seenEmails[email] = struct{}{}
		out.Users = append(out.Users, NormalizedUser{
			LegacyID:        legacyID,
			PolarExternalID: polarExtID,
			PolarCustomerID: polarCustID,
			Email:           email,
			EmailVerified:   rec.EmailVerified,
			Name:            sanitizeOptionalText(rec.Name, maxNameBytes),
			AvatarURL:       SanitizeAvatarURL(rec.Image),
			Role:            cfg.normalizeRole(rec.Role),
			Plan:            cfg.normalizePlan(rec.Plan),
			Banned:          rec.Banned,
			CreatedAt:       sanitizeOptionalText(rec.CreatedAt, 64),
			UpdatedAt:       sanitizeOptionalText(rec.UpdatedAt, 64),
			ScryptHash:      credHashes[legacyID],
		})
	}

	// 3. Normalize social accounts.
	for _, acc := range bundle.Accounts {
		provider := strings.ToLower(strings.TrimSpace(acc.ProviderID))
		if provider == "credential" {
			continue
		}
		uid := strings.TrimSpace(acc.UserID)
		acctID := strings.TrimSpace(acc.AccountID)
		if provider == "" || len(provider) > 64 || !isValidID(uid) || acctID == "" || len(acctID) > 255 ||
			hasControlByte(provider) || hasControlByte(acctID) {
			report.SocialAccountsSkipped++
			report.addWarning("Skipped invalid social account row for legacy user '" + sanitizeWarningRef(uid) + "'")
			continue
		}
		out.SocialAccounts = append(out.SocialAccounts, NormalizedSocialAccount{
			LegacyUserID:   uid,
			Provider:       provider,
			ProviderUserID: acctID,
		})
	}

	// 4. Normalize API keys (fail closed when enabled is omitted/null).
	for _, k := range bundle.APIKeys {
		uid := strings.TrimSpace(k.UserID)
		hash := strings.TrimSpace(k.Key)
		if !isValidID(uid) || !IsCanonicalAPIKeyHash(hash) {
			report.APIKeysSkipped++
			report.addWarning("Skipped invalid API key row for legacy user '" + sanitizeWarningRef(uid) + "'")
			continue
		}
		var windowSecs *int
		if k.RateLimitTimeWindowMS != nil && *k.RateLimitTimeWindowMS > 0 {
			ms := *k.RateLimitTimeWindowMS
			secs := ms / 1000
			if ms%1000 != 0 {
				secs++
			}
			if secs < 1 {
				secs = 1
			}
			if secs > 2_147_483_647 {
				secs = 2_147_483_647
			}
			v := int(secs)
			windowSecs = &v
		}
		var rlMax *int
		if k.RateLimitMax != nil && *k.RateLimitMax > 0 {
			v := *k.RateLimitMax
			rlMax = &v
		}
		rlEnabled := rlMax != nil || windowSecs != nil
		if k.RateLimitEnabled.Set {
			rlEnabled = k.RateLimitEnabled.Value
		}
		name := sanitizeOptionalText(k.Name, 120)
		if name == "" {
			name = "Migrated key"
		}
		var remaining *int64
		if k.Remaining != nil {
			v := max(int64(0), *k.Remaining)
			remaining = &v
		}
		out.APIKeys = append(out.APIKeys, NormalizedAPIKey{
			ID:                  sanitizeOptionalText(k.ID, maxIDBytes),
			LegacyUserID:        uid,
			Name:                name,
			Prefix:              sanitizeOptionalText(k.Prefix, 32),
			Start:               sanitizeOptionalText(k.Start, 32),
			KeyHash:             hash,
			Enabled:             k.Enabled.Set && k.Enabled.Value,
			RateLimitEnabled:    rlEnabled,
			RateLimitMax:        rlMax,
			RateLimitWindowSecs: windowSecs,
			RequestCount:        max(int64(0), k.RequestCount),
			Remaining:           remaining,
			ExpiresAt:           sanitizeOptionalText(k.ExpiresAt, 64),
			Permissions:         k.Permissions,
		})
	}

	// 5. Normalize todos.
	for _, td := range bundle.Todos {
		uid := strings.TrimSpace(td.UserID)
		title := sanitizeOptionalText(td.Title, 500)
		if !isValidID(uid) || title == "" {
			report.TodosSkipped++
			continue
		}
		out.Todos = append(out.Todos, NormalizedTodo{
			ID:           sanitizeOptionalText(td.ID, maxIDBytes),
			LegacyUserID: uid,
			Title:        title,
			Description:  sanitizeMultilineText(td.Description, 4096),
			Completed:    td.Completed,
			Priority:     sanitizeOptionalText(td.Priority, 32),
			DueDate:      sanitizeOptionalText(td.DueDate, 64),
			CreatedAt:    sanitizeOptionalText(td.CreatedAt, 64),
			UpdatedAt:    sanitizeOptionalText(td.UpdatedAt, 64),
		})
	}

	// 6. Normalize user secrets (preserve encrypted payload as-is).
	for _, sec := range bundle.UserSecrets {
		uid := strings.TrimSpace(sec.UserID)
		provider := strings.ToLower(strings.TrimSpace(sec.Provider))
		enc := strings.TrimSpace(sec.EncryptedValue)
		if !isValidID(uid) || provider == "" || len(provider) > 64 || enc == "" || hasControlByte(provider) || hasControlByte(enc) {
			report.UserSecretsSkipped++
			continue
		}
		out.UserSecrets = append(out.UserSecrets, NormalizedUserSecret{
			ID:             sanitizeOptionalText(sec.ID, maxIDBytes),
			LegacyUserID:   uid,
			Provider:       provider,
			Name:           sanitizeOptionalText(sec.Name, 120),
			EncryptedValue: enc,
			Last4:          sanitizeOptionalText(sec.Last4, 16),
			CreatedAt:      sanitizeOptionalText(sec.CreatedAt, 64),
			UpdatedAt:      sanitizeOptionalText(sec.UpdatedAt, 64),
		})
	}

	return out, report
}

// ImportSink persists normalized Better Auth records into an application database.
type ImportSink interface {
	// UpsertUser inserts or locates a user and returns (targetUserID, created, err).
	UpsertUser(ctx context.Context, user NormalizedUser) (targetUserID string, created bool, err error)
	// StoreLegacyHash stores a legacy scrypt hash for targetUserID. Optional: may return (false, nil).
	StoreLegacyHash(ctx context.Context, targetUserID, scryptHash string) (stored bool, err error)
	// UpsertSocialAccount links an OAuth provider to targetUserID.
	UpsertSocialAccount(ctx context.Context, targetUserID string, account NormalizedSocialAccount) (imported bool, err error)
	// UpsertAPIKey persists a Better Auth API key for targetUserID.
	UpsertAPIKey(ctx context.Context, targetUserID string, key NormalizedAPIKey) (imported bool, err error)
	// UpsertTodo persists an imported todo for targetUserID.
	UpsertTodo(ctx context.Context, targetUserID string, todo NormalizedTodo) (imported bool, err error)
	// UpsertUserSecret persists an encrypted user secret for targetUserID.
	UpsertUserSecret(ctx context.Context, targetUserID string, secret NormalizedUserSecret) (imported bool, err error)
}

// ImportBundle normalizes bundle and executes persistence via sink (unless
// cfg.DryRun is true, in which case counters reflect what would be imported
// without calling sink).
func ImportBundle(ctx context.Context, cfg ImportConfig, bundle *ExportBundle, sink ImportSink) (*ImportReport, error) {
	normalized, report := NormalizeBundle(cfg, bundle)

	if !cfg.SkipInvalid && (report.UsersInvalid > 0 ||
		report.InvalidCredentialHashes > 0 ||
		report.SocialAccountsSkipped > 0 ||
		report.APIKeysSkipped > 0 ||
		report.TodosSkipped > 0 ||
		report.UserSecretsSkipped > 0) {
		return report, fmt.Errorf("%w: source bundle contains invalid records", ErrInvalidImportRecord)
	}

	if !cfg.DryRun && sink == nil {
		return report, fmt.Errorf("betterauth: import sink is required when DryRun is false")
	}

	if cfg.DryRun {
		accepted := make(map[string]struct{}, len(normalized.Users))
		report.UsersImported = len(normalized.Users)
		for _, u := range normalized.Users {
			accepted[u.LegacyID] = struct{}{}
			if u.ScryptHash != "" {
				report.LegacyHashesStored++
			}
		}
		for _, sa := range normalized.SocialAccounts {
			if _, ok := accepted[sa.LegacyUserID]; ok {
				report.SocialAccountsImported++
			} else {
				report.SocialAccountsSkipped++
			}
		}
		for _, key := range normalized.APIKeys {
			if _, ok := accepted[key.LegacyUserID]; ok {
				report.APIKeysImported++
			} else {
				report.APIKeysSkipped++
			}
		}
		for _, td := range normalized.Todos {
			if _, ok := accepted[td.LegacyUserID]; ok {
				report.TodosImported++
			} else {
				report.TodosSkipped++
			}
		}
		for _, sec := range normalized.UserSecrets {
			if _, ok := accepted[sec.LegacyUserID]; ok {
				report.UserSecretsImported++
			} else {
				report.UserSecretsSkipped++
			}
		}
		return report, nil
	}

	legacyToTarget := make(map[string]string, len(normalized.Users))
	for _, u := range normalized.Users {
		targetID, created, err := sink.UpsertUser(ctx, u)
		if err != nil {
			if cfg.SkipInvalid && errors.Is(err, ErrInvalidImportRecord) {
				report.UsersInvalid++
				report.addWarning("Failed to import user '" + sanitizeWarningRef(u.LegacyID) + "'")
				continue
			}
			return report, fmt.Errorf("betterauth: upsert user: %w", err)
		}
		legacyToTarget[u.LegacyID] = targetID
		if created {
			report.UsersImported++
		} else {
			report.UsersSkippedExisting++
		}
		if u.ScryptHash != "" {
			stored, err := sink.StoreLegacyHash(ctx, targetID, u.ScryptHash)
			if err != nil {
				return report, err
			}
			if stored {
				report.LegacyHashesStored++
			} else {
				report.LegacyHashesSkipped++
			}
		}
	}

	for _, sa := range normalized.SocialAccounts {
		targetID, ok := legacyToTarget[sa.LegacyUserID]
		if !ok {
			report.SocialAccountsSkipped++
			continue
		}
		imported, err := sink.UpsertSocialAccount(ctx, targetID, sa)
		if err != nil {
			return report, err
		}
		if imported {
			report.SocialAccountsImported++
		} else {
			report.SocialAccountsSkipped++
		}
	}

	for _, key := range normalized.APIKeys {
		targetID, ok := legacyToTarget[key.LegacyUserID]
		if !ok {
			report.APIKeysSkipped++
			continue
		}
		imported, err := sink.UpsertAPIKey(ctx, targetID, key)
		if err != nil {
			return report, err
		}
		if imported {
			report.APIKeysImported++
		} else {
			report.APIKeysSkipped++
		}
	}

	for _, td := range normalized.Todos {
		targetID, ok := legacyToTarget[td.LegacyUserID]
		if !ok {
			report.TodosSkipped++
			continue
		}
		imported, err := sink.UpsertTodo(ctx, targetID, td)
		if err != nil {
			return report, err
		}
		if imported {
			report.TodosImported++
		} else {
			report.TodosSkipped++
		}
	}

	for _, sec := range normalized.UserSecrets {
		targetID, ok := legacyToTarget[sec.LegacyUserID]
		if !ok {
			report.UserSecretsSkipped++
			continue
		}
		imported, err := sink.UpsertUserSecret(ctx, targetID, sec)
		if err != nil {
			return report, err
		}
		if imported {
			report.UserSecretsImported++
		} else {
			report.UserSecretsSkipped++
		}
	}

	return report, nil
}

func isValidID(s string) bool {
	return s != "" && len(s) <= maxIDBytes && !hasControlByte(s)
}

func hasControlByte(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7F {
			return true
		}
	}
	return false
}

func sanitizeWarningRef(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if !unicode.IsControl(r) {
			b.WriteRune(r)
		}
	}
	s := b.String()
	if s == "" {
		return "<empty>"
	}
	return truncateUTF8(s, maxWarningRefBytes)
}

func sanitizeOptionalText(raw string, maxBytes int) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasControlByte(trimmed) {
		return ""
	}
	return strings.TrimRight(truncateUTF8(trimmed, maxBytes), " \t")
}

func sanitizeMultilineText(raw string, maxBytes int) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	for i := 0; i < len(trimmed); i++ {
		b := trimmed[i]
		if (b < 0x20 && b != '\n' && b != '\r' && b != '\t') || b == 0x7F {
			return ""
		}
	}
	return strings.TrimRight(truncateUTF8(trimmed, maxBytes), " \t")
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// Summary returns a readable summary of imported, invalid, skipped, and warning counts.
func (r *ImportReport) Summary() string {
	skipped := r.UsersSkippedExisting + r.LegacyHashesSkipped + r.SocialAccountsSkipped + r.APIKeysSkipped + r.TodosSkipped + r.UserSecretsSkipped
	base := "users=" + strconv.Itoa(r.UsersImported) +
		" hashes=" + strconv.Itoa(r.LegacyHashesStored) +
		" social=" + strconv.Itoa(r.SocialAccountsImported) +
		" apiKeys=" + strconv.Itoa(r.APIKeysImported) +
		" todos=" + strconv.Itoa(r.TodosImported) +
		" secrets=" + strconv.Itoa(r.UserSecretsImported) +
		" invalid=" + strconv.Itoa(r.UsersInvalid+r.InvalidCredentialHashes) +
		" skipped=" + strconv.Itoa(skipped) +
		" warnings=" + strconv.Itoa(len(r.Warnings))
	if r.DryRun {
		return "dryRun=true " + base
	}
	return base
}
