package betterauth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	// ErrNotFound is returned by Store implementations when a record does not exist.
	ErrNotFound = errors.New("betterauth: record not found")
	// ErrConflict is returned by Store implementations on uniqueness violations (e.g. duplicate email or username).
	ErrConflict = errors.New("betterauth: record conflict")
	// ErrTokenExpired is returned when a verification token existed but has passed its ExpiresAt timestamp.
	ErrTokenExpired = errors.New("betterauth: verification token expired")
)

// User represents a Better Auth user record.
type User struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	Email           string          `json:"email"`
	EmailVerified   bool            `json:"emailVerified"`
	Image           *string         `json:"image"`
	Username        *string         `json:"username,omitempty"`
	DisplayUsername *string         `json:"displayUsername,omitempty"`
	Timezone        string          `json:"timezone,omitempty"`
	Role            string          `json:"role"`
	Banned          bool            `json:"banned"`
	BanReason       *string         `json:"banReason"`
	BanExpires      *time.Time      `json:"banExpires"`
	Preferences     json.RawMessage `json:"-"`
	CreatedAt       time.Time       `json:"createdAt"`
	UpdatedAt       time.Time       `json:"updatedAt"`
}

// IsBannedAt reports whether the user has an active ban at time now.
func (u *User) IsBannedAt(now time.Time) bool {
	if u == nil || !u.Banned {
		return false
	}
	if u.BanExpires == nil {
		return true
	}
	return u.BanExpires.After(now)
}

// Account represents a Better Auth credential or OAuth provider account row.
type Account struct {
	ID           string    `json:"id"`
	AccountID    string    `json:"accountId"`
	ProviderID   string    `json:"providerId"`
	UserID       string    `json:"userId"`
	Password     *string   `json:"-"`
	AccessToken  *string   `json:"-"`
	RefreshToken *string   `json:"-"`
	IDToken      *string   `json:"-"`
	Scope        *string   `json:"scope,omitempty"`
	CreatedAt    time.Time `json:"createdAt"`
	UpdatedAt    time.Time `json:"updatedAt"`
}

// Session represents an active Better Auth session row.
type Session struct {
	ID             string    `json:"id"`
	Token          string    `json:"token"`
	UserID         string    `json:"userId"`
	ExpiresAt      time.Time `json:"expiresAt"`
	IPAddress      *string   `json:"ipAddress"`
	UserAgent      *string   `json:"userAgent"`
	ImpersonatedBy *string   `json:"impersonatedBy"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

// SessionEnvelope matches Better Auth's `{ "session": ..., "user": ... }` JSON payload.
type SessionEnvelope struct {
	Session Session `json:"session"`
	User    User    `json:"user"`
}

// Verification represents a single-use Better Auth verification/token row.
type Verification struct {
	ID         string    `json:"id"`
	Identifier string    `json:"identifier"`
	Value      string    `json:"value"`
	ExpiresAt  time.Time `json:"expiresAt"`
	CreatedAt  time.Time `json:"createdAt"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

// APIKey represents a Better Auth API key row (compatible with rf_ / zts_ / custom prefixes).
type APIKey struct {
	ID                  string          `json:"id"`
	Name                string          `json:"name"`
	Start               string          `json:"start"`
	Prefix              string          `json:"prefix"`
	KeyHash             string          `json:"-"`
	RawKey              string          `json:"key,omitempty"`
	UserID              string          `json:"userId"`
	Enabled             bool            `json:"enabled"`
	RateLimitEnabled    bool            `json:"rateLimitEnabled"`
	RateLimitTimeWindow int64           `json:"rateLimitTimeWindow"` // milliseconds
	RateLimitMax        int             `json:"rateLimitMax"`
	RequestCount        int             `json:"requestCount"`
	LastRequest         *time.Time      `json:"lastRequest"`
	ExpiresAt           *time.Time      `json:"expiresAt"`
	Permissions         json.RawMessage `json:"permissions,omitempty"`
	Metadata            json.RawMessage `json:"metadata,omitempty"`
	CreatedAt           time.Time       `json:"createdAt"`
	UpdatedAt           time.Time       `json:"updatedAt"`
}

// UpdateUserInput specifies fields to update on a user record. Nil pointer fields are left unchanged.
type UpdateUserInput struct {
	Name            *string
	Email           *string
	EmailVerified   *bool
	Image           *string
	ClearImage      bool
	Username        *string
	DisplayUsername *string
	Timezone        *string
	Role            *string
	Banned          *bool
	BanReason       *string
	ClearBanReason  bool
	BanExpires      *time.Time
	ClearBanExpires bool
	Preferences     json.RawMessage
	UpdatedAt       time.Time
}

// UpdateAPIKeyInput specifies fields to update on an API key record.
type UpdateAPIKeyInput struct {
	Name           *string
	Enabled        *bool
	ExpiresAt      *time.Time
	ClearExpiresAt bool
	Metadata       json.RawMessage
	Permissions    json.RawMessage
	UpdatedAt      time.Time
}

// ListUsersParams controls pagination, filtering, and sorting for Admin list-users.
type ListUsersParams struct {
	Limit         int
	Offset        int
	SearchValue   string
	SortBy        string // "createdAt", "email", "name", "role"
	SortDirection string // "asc", "desc"
}

// ListUsersResult is returned by Store.ListUsers.
type ListUsersResult struct {
	Users  []User `json:"users"`
	Total  int    `json:"total"`
	Limit  int    `json:"limit"`
	Offset int    `json:"offset"`
}

// Store is the persistence contract for Better Auth's HTTP Manager.
// Two production-ready adapters are provided: MemoryStore and PostgresStore.
type Store interface {
	CreateUser(ctx context.Context, user *User) error
	GetUserByID(ctx context.Context, id string) (*User, error)
	GetUserByEmail(ctx context.Context, email string) (*User, error)
	GetUserByUsername(ctx context.Context, username string) (*User, error)
	UpdateUser(ctx context.Context, id string, patch UpdateUserInput) (*User, error)
	DeleteUser(ctx context.Context, id string) error
	ListUsers(ctx context.Context, params ListUsersParams) (ListUsersResult, error)

	CreateAccount(ctx context.Context, account *Account) error
	GetCredentialAccount(ctx context.Context, userID string) (*Account, error)
	GetOAuthAccount(ctx context.Context, providerID, accountID string) (*Account, error)
	GetUserOAuthAccount(ctx context.Context, userID, providerID string) (*Account, error)
	ListAccountsByUser(ctx context.Context, userID string) ([]Account, error)
	UpdateAccountPassword(ctx context.Context, accountID, passwordHash string, updatedAt time.Time) error
	UpdateAccountTokens(ctx context.Context, accountID string, accountExternalID, accessToken, refreshToken, idToken, scope *string, updatedAt time.Time) error
	DeleteAccount(ctx context.Context, userID, providerID string) error
	DeleteUserAccounts(ctx context.Context, userID string) error

	CreateSession(ctx context.Context, session *Session) error
	GetSessionByToken(ctx context.Context, token string) (*Session, error)
	ListSessionsByUser(ctx context.Context, userID string, now time.Time) ([]Session, error)
	UpdateSessionExpiry(ctx context.Context, sessionID string, expiresAt, updatedAt time.Time) error
	DeleteSessionByToken(ctx context.Context, token string) error
	DeleteSessionByID(ctx context.Context, id string) error
	DeleteUserSessions(ctx context.Context, userID string) error
	DeleteOtherUserSessions(ctx context.Context, userID, keepToken string) error

	CreateVerification(ctx context.Context, v *Verification) error
	ConsumeVerification(ctx context.Context, identifier string, now time.Time) (*Verification, error)
	GetVerification(ctx context.Context, identifier string) (*Verification, error)
	DeleteVerificationByID(ctx context.Context, id string) error
	DeleteVerificationsByIdentifier(ctx context.Context, identifier string) error

	CreateAPIKey(ctx context.Context, key *APIKey) error
	GetAPIKeyByHash(ctx context.Context, keyHash string) (*APIKey, error)
	GetAPIKeyByID(ctx context.Context, userID, keyID string) (*APIKey, error)
	ListAPIKeysByUser(ctx context.Context, userID string) ([]APIKey, error)
	UpdateAPIKey(ctx context.Context, userID, keyID string, patch UpdateAPIKeyInput) (*APIKey, error)
	RecordAPIKeyUsage(ctx context.Context, keyID string, requestCount int, lastRequest time.Time) error
	DeleteAPIKey(ctx context.Context, userID, keyID string) error
}

// MemoryStore is a concurrency-safe in-memory Store implementation suitable for
// tests, prototypes, and ephemeral environments.
type MemoryStore struct {
	mu            sync.RWMutex
	users         map[string]*User
	accounts      map[string]*Account
	sessions      map[string]*Session // keyed by session ID
	verifications map[string]*Verification
	apiKeys       map[string]*APIKey
}

// NewMemoryStore creates an initialized in-memory Store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		users:         make(map[string]*User),
		accounts:      make(map[string]*Account),
		sessions:      make(map[string]*Session),
		verifications: make(map[string]*Verification),
		apiKeys:       make(map[string]*APIKey),
	}
}

func cloneStrPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneTimePtr(p *time.Time) *time.Time {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneUser(u *User) *User {
	if u == nil {
		return nil
	}
	cp := *u
	cp.Image = cloneStrPtr(u.Image)
	cp.Username = cloneStrPtr(u.Username)
	cp.DisplayUsername = cloneStrPtr(u.DisplayUsername)
	cp.BanReason = cloneStrPtr(u.BanReason)
	cp.BanExpires = cloneTimePtr(u.BanExpires)
	if u.Preferences != nil {
		cp.Preferences = slices.Clone(u.Preferences)
	}
	return &cp
}

func cloneAccount(a *Account) *Account {
	if a == nil {
		return nil
	}
	cp := *a
	cp.Password = cloneStrPtr(a.Password)
	cp.AccessToken = cloneStrPtr(a.AccessToken)
	cp.RefreshToken = cloneStrPtr(a.RefreshToken)
	cp.IDToken = cloneStrPtr(a.IDToken)
	cp.Scope = cloneStrPtr(a.Scope)
	return &cp
}

func cloneSession(s *Session) *Session {
	if s == nil {
		return nil
	}
	cp := *s
	cp.IPAddress = cloneStrPtr(s.IPAddress)
	cp.UserAgent = cloneStrPtr(s.UserAgent)
	cp.ImpersonatedBy = cloneStrPtr(s.ImpersonatedBy)
	return &cp
}

func cloneAPIKey(k *APIKey) *APIKey {
	if k == nil {
		return nil
	}
	cp := *k
	cp.LastRequest = cloneTimePtr(k.LastRequest)
	cp.ExpiresAt = cloneTimePtr(k.ExpiresAt)
	if k.Permissions != nil {
		cp.Permissions = slices.Clone(k.Permissions)
	}
	if k.Metadata != nil {
		cp.Metadata = slices.Clone(k.Metadata)
	}
	return &cp
}

func (m *MemoryStore) CreateUser(_ context.Context, user *User) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.users[user.ID]; exists {
		return ErrConflict
	}
	normEmail := strings.ToLower(strings.TrimSpace(user.Email))
	normUsername := normalizeUsernamePtr(user.Username)
	for _, existing := range m.users {
		if strings.EqualFold(existing.Email, normEmail) {
			return ErrConflict
		}
		if normUsername != nil && existing.Username != nil && strings.EqualFold(*existing.Username, *normUsername) {
			return ErrConflict
		}
	}
	cp := cloneUser(user)
	cp.Email = normEmail
	cp.Username = normUsername
	m.users[cp.ID] = cp
	return nil
}

func (m *MemoryStore) GetUserByID(_ context.Context, id string) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[id]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneUser(u), nil
}

func (m *MemoryStore) GetUserByEmail(_ context.Context, email string) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	norm := strings.ToLower(strings.TrimSpace(email))
	for _, u := range m.users {
		if strings.EqualFold(u.Email, norm) {
			return cloneUser(u), nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) GetUserByUsername(_ context.Context, username string) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	norm := strings.ToLower(strings.TrimSpace(username))
	for _, u := range m.users {
		if u.Username != nil && strings.EqualFold(*u.Username, norm) {
			return cloneUser(u), nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) UpdateUser(_ context.Context, id string, patch UpdateUserInput) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return nil, ErrNotFound
	}
	var normEmail, normUsername string
	if patch.Email != nil {
		normEmail = strings.ToLower(strings.TrimSpace(*patch.Email))
		for otherID, other := range m.users {
			if otherID != id && strings.EqualFold(other.Email, normEmail) {
				return nil, ErrConflict
			}
		}
	}
	if patch.Username != nil {
		normUsername = strings.ToLower(strings.TrimSpace(*patch.Username))
	}
	if normUsername != "" {
		for otherID, other := range m.users {
			if otherID != id && other.Username != nil && strings.EqualFold(*other.Username, normUsername) {
				return nil, ErrConflict
			}
		}
	}
	if patch.Email != nil {
		u.Email = normEmail
	}
	if normUsername != "" {
		u.Username = &normUsername
	}
	if patch.Name != nil {
		u.Name = *patch.Name
	}
	if patch.EmailVerified != nil {
		u.EmailVerified = *patch.EmailVerified
	}
	if patch.ClearImage {
		u.Image = nil
	} else if patch.Image != nil {
		u.Image = cloneStrPtr(patch.Image)
	}
	if patch.DisplayUsername != nil {
		u.DisplayUsername = cloneStrPtr(patch.DisplayUsername)
	}
	if patch.Timezone != nil {
		u.Timezone = *patch.Timezone
	}
	if patch.Role != nil {
		u.Role = *patch.Role
	}
	if patch.Banned != nil {
		u.Banned = *patch.Banned
	}
	if patch.ClearBanReason {
		u.BanReason = nil
	} else if patch.BanReason != nil {
		u.BanReason = cloneStrPtr(patch.BanReason)
	}
	if patch.ClearBanExpires {
		u.BanExpires = nil
	} else if patch.BanExpires != nil {
		u.BanExpires = cloneTimePtr(patch.BanExpires)
	}
	if patch.Preferences != nil {
		u.Preferences = slices.Clone(patch.Preferences)
	}
	if !patch.UpdatedAt.IsZero() {
		u.UpdatedAt = patch.UpdatedAt
	}
	return cloneUser(u), nil
}

func (m *MemoryStore) DeleteUser(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[id]; !ok {
		return ErrNotFound
	}
	delete(m.users, id)
	return nil
}

func (m *MemoryStore) ListUsers(_ context.Context, params ListUsersParams) (ListUsersResult, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	search := strings.ToLower(strings.TrimSpace(params.SearchValue))
	filtered := make([]User, 0, len(m.users))
	for _, u := range m.users {
		if search != "" {
			matchEmail := strings.Contains(strings.ToLower(u.Email), search)
			matchName := strings.Contains(strings.ToLower(u.Name), search)
			matchUser := u.Username != nil && strings.Contains(strings.ToLower(*u.Username), search)
			if !matchEmail && !matchName && !matchUser {
				continue
			}
		}
		filtered = append(filtered, *cloneUser(u))
	}

	desc := strings.EqualFold(params.SortDirection, "desc")
	slices.SortFunc(filtered, func(a, b User) int {
		var cmp int
		switch params.SortBy {
		case "email":
			cmp = strings.Compare(strings.ToLower(a.Email), strings.ToLower(b.Email))
		case "name":
			cmp = strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
		case "role":
			cmp = strings.Compare(strings.ToLower(a.Role), strings.ToLower(b.Role))
		default:
			if a.CreatedAt.Before(b.CreatedAt) {
				cmp = -1
			} else if a.CreatedAt.After(b.CreatedAt) {
				cmp = 1
			}
		}
		if cmp == 0 {
			cmp = strings.Compare(a.ID, b.ID)
		}
		if desc {
			return -cmp
		}
		return cmp
	})

	total := len(filtered)
	limit := params.Limit
	if limit <= 0 {
		limit = 50
	}
	offset := max(params.Offset, 0)
	if offset >= total {
		return ListUsersResult{Users: []User{}, Total: total, Limit: limit, Offset: offset}, nil
	}
	end := min(offset+limit, total)
	return ListUsersResult{
		Users:  filtered[offset:end],
		Total:  total,
		Limit:  limit,
		Offset: offset,
	}, nil
}

func (m *MemoryStore) CreateAccount(_ context.Context, account *Account) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.accounts[account.ID]; exists {
		return ErrConflict
	}
	m.accounts[account.ID] = cloneAccount(account)
	return nil
}

func (m *MemoryStore) GetCredentialAccount(_ context.Context, userID string) (*Account, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, a := range m.accounts {
		if a.UserID == userID && a.ProviderID == "credential" {
			return cloneAccount(a), nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) GetOAuthAccount(_ context.Context, providerID, accountID string) (*Account, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, a := range m.accounts {
		if a.ProviderID == providerID && a.AccountID == accountID {
			return cloneAccount(a), nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) GetUserOAuthAccount(_ context.Context, userID, providerID string) (*Account, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, a := range m.accounts {
		if a.UserID == userID && a.ProviderID == providerID {
			return cloneAccount(a), nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) ListAccountsByUser(_ context.Context, userID string) ([]Account, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Account, 0)
	for _, a := range m.accounts {
		if a.UserID == userID {
			out = append(out, *cloneAccount(a))
		}
	}
	slices.SortFunc(out, func(a, b Account) int {
		if a.CreatedAt.Before(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.After(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

func (m *MemoryStore) UpdateAccountPassword(_ context.Context, accountID, passwordHash string, updatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.accounts[accountID]
	if !ok {
		return ErrNotFound
	}
	pw := passwordHash
	a.Password = &pw
	a.UpdatedAt = updatedAt
	return nil
}

func (m *MemoryStore) UpdateAccountTokens(_ context.Context, accountID string, accountExternalID, accessToken, refreshToken, idToken, scope *string, updatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.accounts[accountID]
	if !ok {
		return ErrNotFound
	}
	if accountExternalID != nil {
		a.AccountID = *accountExternalID
	}
	if accessToken != nil {
		a.AccessToken = cloneStrPtr(accessToken)
	}
	if refreshToken != nil {
		a.RefreshToken = cloneStrPtr(refreshToken)
	}
	if idToken != nil {
		a.IDToken = cloneStrPtr(idToken)
	}
	if scope != nil {
		a.Scope = cloneStrPtr(scope)
	}
	a.UpdatedAt = updatedAt
	return nil
}

func (m *MemoryStore) DeleteAccount(_ context.Context, userID, providerID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	deleted := false
	for id, a := range m.accounts {
		if a.UserID == userID && a.ProviderID == providerID {
			delete(m.accounts, id)
			deleted = true
		}
	}
	if !deleted {
		return ErrNotFound
	}
	return nil
}

func (m *MemoryStore) DeleteUserAccounts(_ context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, a := range m.accounts {
		if a.UserID == userID {
			delete(m.accounts, id)
		}
	}
	return nil
}

func (m *MemoryStore) CreateSession(_ context.Context, session *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.sessions[session.ID]; exists {
		return ErrConflict
	}
	if session.Token != "" {
		for _, existing := range m.sessions {
			if constantTimeStringEqual(existing.Token, session.Token) {
				return ErrConflict
			}
		}
	}
	m.sessions[session.ID] = cloneSession(session)
	return nil
}

func constantTimeStringEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (m *MemoryStore) GetSessionByToken(_ context.Context, token string) (*Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var matched *Session
	for _, s := range m.sessions {
		if constantTimeStringEqual(s.Token, token) {
			matched = cloneSession(s)
		}
	}
	if matched != nil {
		return matched, nil
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) ListSessionsByUser(_ context.Context, userID string, now time.Time) ([]Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Session, 0)
	for _, s := range m.sessions {
		if s.UserID == userID && s.ExpiresAt.After(now) {
			out = append(out, *cloneSession(s))
		}
	}
	slices.SortFunc(out, func(a, b Session) int {
		if a.CreatedAt.After(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.Before(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

func (m *MemoryStore) UpdateSessionExpiry(_ context.Context, sessionID string, expiresAt, updatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[sessionID]
	if !ok {
		return ErrNotFound
	}
	s.ExpiresAt = expiresAt
	s.UpdatedAt = updatedAt
	return nil
}

func (m *MemoryStore) DeleteSessionByToken(_ context.Context, token string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.sessions {
		if constantTimeStringEqual(s.Token, token) {
			delete(m.sessions, id)
		}
	}
	return nil
}

func (m *MemoryStore) DeleteSessionByID(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
	return nil
}

func (m *MemoryStore) DeleteUserSessions(_ context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.sessions {
		if s.UserID == userID {
			delete(m.sessions, id)
		}
	}
	return nil
}

func (m *MemoryStore) DeleteOtherUserSessions(_ context.Context, userID, keepToken string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.sessions {
		if s.UserID == userID && !constantTimeStringEqual(s.Token, keepToken) {
			delete(m.sessions, id)
		}
	}
	return nil
}

func (m *MemoryStore) CreateVerification(_ context.Context, v *Verification) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.verifications[v.ID]; exists {
		return ErrConflict
	}
	cp := *v
	m.verifications[v.ID] = &cp
	return nil
}

func (m *MemoryStore) ConsumeVerification(_ context.Context, identifier string, now time.Time) (*Verification, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, v := range m.verifications {
		if v.Identifier == identifier {
			cp := *v
			delete(m.verifications, id)
			if !cp.ExpiresAt.After(now) {
				return nil, ErrTokenExpired
			}
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) GetVerification(_ context.Context, identifier string) (*Verification, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, v := range m.verifications {
		if v.Identifier == identifier {
			cp := *v
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) DeleteVerificationByID(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.verifications, id)
	return nil
}

func (m *MemoryStore) DeleteVerificationsByIdentifier(_ context.Context, identifier string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, v := range m.verifications {
		if v.Identifier == identifier {
			delete(m.verifications, id)
		}
	}
	return nil
}

func (m *MemoryStore) CreateAPIKey(_ context.Context, key *APIKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.apiKeys[key.ID]; exists {
		return ErrConflict
	}
	if key.KeyHash != "" {
		for _, existing := range m.apiKeys {
			if constantTimeStringEqual(existing.KeyHash, key.KeyHash) {
				return ErrConflict
			}
		}
	}
	cp := cloneAPIKey(key)
	cp.RawKey = "" // never retain plaintext in store
	m.apiKeys[cp.ID] = cp
	return nil
}

func (m *MemoryStore) GetAPIKeyByHash(_ context.Context, keyHash string) (*APIKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var matched *APIKey
	for _, k := range m.apiKeys {
		if constantTimeStringEqual(k.KeyHash, keyHash) {
			matched = cloneAPIKey(k)
		}
	}
	if matched != nil {
		return matched, nil
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) GetAPIKeyByID(_ context.Context, userID, keyID string) (*APIKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	k, ok := m.apiKeys[keyID]
	if !ok || k.UserID != userID {
		return nil, ErrNotFound
	}
	return cloneAPIKey(k), nil
}

func (m *MemoryStore) ListAPIKeysByUser(_ context.Context, userID string) ([]APIKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]APIKey, 0)
	for _, k := range m.apiKeys {
		if k.UserID == userID {
			out = append(out, *cloneAPIKey(k))
		}
	}
	slices.SortFunc(out, func(a, b APIKey) int {
		if a.CreatedAt.After(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.Before(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

func (m *MemoryStore) UpdateAPIKey(_ context.Context, userID, keyID string, patch UpdateAPIKeyInput) (*APIKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.apiKeys[keyID]
	if !ok || k.UserID != userID {
		return nil, ErrNotFound
	}
	if patch.Name != nil {
		k.Name = *patch.Name
	}
	if patch.Enabled != nil {
		k.Enabled = *patch.Enabled
	}
	if patch.ClearExpiresAt {
		k.ExpiresAt = nil
	} else if patch.ExpiresAt != nil {
		k.ExpiresAt = cloneTimePtr(patch.ExpiresAt)
	}
	if patch.Metadata != nil {
		k.Metadata = slices.Clone(patch.Metadata)
	}
	if patch.Permissions != nil {
		k.Permissions = slices.Clone(patch.Permissions)
	}
	if !patch.UpdatedAt.IsZero() {
		k.UpdatedAt = patch.UpdatedAt
	}
	return cloneAPIKey(k), nil
}

func (m *MemoryStore) RecordAPIKeyUsage(_ context.Context, keyID string, requestCount int, lastRequest time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.apiKeys[keyID]
	if !ok {
		return ErrNotFound
	}
	k.RequestCount = requestCount
	t := lastRequest
	k.LastRequest = &t
	k.UpdatedAt = lastRequest
	return nil
}

func (m *MemoryStore) DeleteAPIKey(_ context.Context, userID, keyID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.apiKeys[keyID]
	if !ok || k.UserID != userID {
		return ErrNotFound
	}
	delete(m.apiKeys, keyID)
	return nil
}
