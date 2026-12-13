package betterauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// PostgresSchema configures the PostgreSQL table names used by PostgresStore.
// Better Auth's default schema uses singular names ("user", "account", "session",
// "verification", "apikey"), while many Drizzle/Prisma deployments use plural
// names ("users", "accounts", "session", "verifications", "apikey").
type PostgresSchema struct {
	Users         string
	Accounts      string
	Sessions      string
	Verifications string
	APIKeys       string
}

// DefaultPostgresSchema returns Better Auth's default singular table names.
func DefaultPostgresSchema() PostgresSchema {
	return PostgresSchema{
		Users:         "user",
		Accounts:      "account",
		Sessions:      "session",
		Verifications: "verification",
		APIKeys:       "apikey",
	}
}

// PluralPostgresSchema returns the pluralized Drizzle/Prisma table names
// ("users", "accounts", "session", "verifications", "apikey").
func PluralPostgresSchema() PostgresSchema {
	return PostgresSchema{
		Users:         "users",
		Accounts:      "accounts",
		Sessions:      "session",
		Verifications: "verifications",
		APIKeys:       "apikey",
	}
}

// PostgresOption configures a PostgresStore.
type PostgresOption func(*PostgresStore)

// WithPostgresSchema overrides the table names used by PostgresStore.
func WithPostgresSchema(schema PostgresSchema) PostgresOption {
	return func(s *PostgresStore) {
		if strings.TrimSpace(schema.Users) != "" {
			s.schema.Users = schema.Users
		}
		if strings.TrimSpace(schema.Accounts) != "" {
			s.schema.Accounts = schema.Accounts
		}
		if strings.TrimSpace(schema.Sessions) != "" {
			s.schema.Sessions = schema.Sessions
		}
		if strings.TrimSpace(schema.Verifications) != "" {
			s.schema.Verifications = schema.Verifications
		}
		if strings.TrimSpace(schema.APIKeys) != "" {
			s.schema.APIKeys = schema.APIKeys
		}
	}
}

// PostgresStore implements Store against a PostgreSQL *sql.DB (compatible with
// github.com/jackc/pgx/v5/stdlib, lib/pq, or any Postgres database/sql driver).
type PostgresStore struct {
	db     *sql.DB
	schema PostgresSchema
}

// NewPostgresStore creates a PostgresStore using the supplied *sql.DB.
// Table names default to DefaultPostgresSchema() and may be customized via
// WithPostgresSchema(PluralPostgresSchema()).
func NewPostgresStore(db *sql.DB, opts ...PostgresOption) (*PostgresStore, error) {
	if db == nil {
		return nil, errors.New("betterauth: postgres db must not be nil")
	}
	s := &PostgresStore{
		db:     db,
		schema: DefaultPostgresSchema(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	for _, tbl := range []string{s.schema.Users, s.schema.Accounts, s.schema.Sessions, s.schema.Verifications, s.schema.APIKeys} {
		if !isSafePGIdent(tbl) {
			return nil, fmt.Errorf("betterauth: invalid postgres table identifier %q", tbl)
		}
	}
	return s, nil
}

// Schema returns the resolved table names configured on PostgresStore.
func (p *PostgresStore) Schema() PostgresSchema {
	return p.schema
}

func isSafePGIdent(ident string) bool {
	if ident == "" || len(ident) > 63 {
		return false
	}
	for i := 0; i < len(ident); i++ {
		c := ident[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func quoteIdent(ident string) string {
	return `"` + ident + `"`
}

func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "23505"
	}
	var sqlStater interface{ SQLState() string }
	if errors.As(err, &sqlStater) {
		return sqlStater.SQLState() == "23505"
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "23505") ||
		strings.Contains(msg, "duplicate key") ||
		strings.Contains(msg, "unique constraint")
}

func normalizeUsernamePtr(username *string) *string {
	if username == nil {
		return nil
	}
	norm := strings.ToLower(strings.TrimSpace(*username))
	if norm == "" {
		return nil
	}
	return &norm
}

func escapeLikePattern(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func (p *PostgresStore) userSelectCols() string {
	return `"id", COALESCE("name", ''), "email", COALESCE("emailVerified", false), "image", "username", "displayUsername", COALESCE("role", 'user'), COALESCE("banned", false), "banReason", "banExpires", "createdAt", "updatedAt", COALESCE("timezone", ''), "preferences"`
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanPGUser(row rowScanner) (*User, error) {
	var u User
	var img, uname, dispUname, banReason sql.NullString
	var banExp, updatedAt sql.NullTime
	var preferences []byte
	err := row.Scan(
		&u.ID, &u.Name, &u.Email, &u.EmailVerified,
		&img, &uname, &dispUname,
		&u.Role, &u.Banned, &banReason, &banExp,
		&u.CreatedAt, &updatedAt, &u.Timezone, &preferences,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(preferences) > 0 {
		u.Preferences = preferences
	}
	if img.Valid {
		s := img.String
		u.Image = &s
	}
	if uname.Valid {
		s := uname.String
		u.Username = &s
	}
	if dispUname.Valid {
		s := dispUname.String
		u.DisplayUsername = &s
	}
	if banReason.Valid {
		s := banReason.String
		u.BanReason = &s
	}
	if banExp.Valid {
		t := banExp.Time
		u.BanExpires = &t
	}
	if updatedAt.Valid {
		u.UpdatedAt = updatedAt.Time
	} else {
		u.UpdatedAt = u.CreatedAt
	}
	return &u, nil
}

func (p *PostgresStore) CreateUser(ctx context.Context, user *User) error {
	var preferences any
	if len(user.Preferences) > 0 {
		preferences = []byte(user.Preferences)
	}
	q := fmt.Sprintf(`
		INSERT INTO %s ("id", "name", "email", "emailVerified", "image", "username", "displayUsername", "role", "banned", "banReason", "banExpires", "createdAt", "updatedAt", "timezone", "preferences")
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
	`, quoteIdent(p.schema.Users))
	_, err := p.db.ExecContext(ctx, q,
		user.ID, user.Name, strings.ToLower(strings.TrimSpace(user.Email)), user.EmailVerified,
		user.Image, normalizeUsernamePtr(user.Username), user.DisplayUsername,
		user.Role, user.Banned, user.BanReason, user.BanExpires,
		user.CreatedAt, user.UpdatedAt, user.Timezone, preferences,
	)
	if isUniqueViolation(err) {
		return ErrConflict
	}
	return err
}

func (p *PostgresStore) GetUserByID(ctx context.Context, id string) (*User, error) {
	q := fmt.Sprintf(`SELECT %s FROM %s WHERE "id" = $1 LIMIT 1`, p.userSelectCols(), quoteIdent(p.schema.Users))
	return scanPGUser(p.db.QueryRowContext(ctx, q, id))
}

func (p *PostgresStore) GetUserByEmail(ctx context.Context, email string) (*User, error) {
	q := fmt.Sprintf(`SELECT %s FROM %s WHERE LOWER("email") = LOWER($1) LIMIT 1`, p.userSelectCols(), quoteIdent(p.schema.Users))
	return scanPGUser(p.db.QueryRowContext(ctx, q, strings.TrimSpace(email)))
}

func (p *PostgresStore) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	q := fmt.Sprintf(`SELECT %s FROM %s WHERE LOWER("username") = LOWER($1) LIMIT 1`, p.userSelectCols(), quoteIdent(p.schema.Users))
	return scanPGUser(p.db.QueryRowContext(ctx, q, strings.TrimSpace(username)))
}

func (p *PostgresStore) UpdateUser(ctx context.Context, id string, patch UpdateUserInput) (*User, error) {
	sets := make([]string, 0, 12)
	args := make([]any, 0, 13)
	addSet := func(col string, val any) {
		args = append(args, val)
		sets = append(sets, fmt.Sprintf(`%s = $%d`, quoteIdent(col), len(args)))
	}

	if patch.Name != nil {
		addSet("name", *patch.Name)
	}
	if patch.Email != nil {
		addSet("email", strings.ToLower(strings.TrimSpace(*patch.Email)))
	}
	if patch.EmailVerified != nil {
		addSet("emailVerified", *patch.EmailVerified)
	}
	if patch.ClearImage {
		sets = append(sets, `"image" = NULL`)
	} else if patch.Image != nil {
		addSet("image", *patch.Image)
	}
	if patch.Username != nil {
		addSet("username", strings.ToLower(strings.TrimSpace(*patch.Username)))
	}
	if patch.DisplayUsername != nil {
		addSet("displayUsername", *patch.DisplayUsername)
	}
	if patch.Timezone != nil {
		addSet("timezone", strings.TrimSpace(*patch.Timezone))
	}
	if patch.Role != nil {
		addSet("role", *patch.Role)
	}
	if patch.Banned != nil {
		addSet("banned", *patch.Banned)
	}
	if patch.ClearBanReason {
		sets = append(sets, `"banReason" = NULL`)
	} else if patch.BanReason != nil {
		addSet("banReason", *patch.BanReason)
	}
	if patch.ClearBanExpires {
		sets = append(sets, `"banExpires" = NULL`)
	} else if patch.BanExpires != nil {
		addSet("banExpires", *patch.BanExpires)
	}
	if len(patch.Preferences) > 0 {
		addSet("preferences", []byte(patch.Preferences))
	}
	updatedAt := patch.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	addSet("updatedAt", updatedAt)

	args = append(args, id)
	q := fmt.Sprintf(`UPDATE %s SET %s WHERE "id" = $%d RETURNING %s`,
		quoteIdent(p.schema.Users), strings.Join(sets, ", "), len(args), p.userSelectCols())
	u, err := scanPGUser(p.db.QueryRowContext(ctx, q, args...))
	if isUniqueViolation(err) {
		return nil, ErrConflict
	}
	return u, err
}

func (p *PostgresStore) DeleteUser(ctx context.Context, id string) error {
	q := fmt.Sprintf(`DELETE FROM %s WHERE "id" = $1`, quoteIdent(p.schema.Users))
	res, err := p.db.ExecContext(ctx, q, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) ListUsers(ctx context.Context, params ListUsersParams) (ListUsersResult, error) {
	limit := params.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	offset := max(params.Offset, 0)

	orderCol := `"createdAt"`
	switch params.SortBy {
	case "email":
		orderCol = `"email"`
	case "name":
		orderCol = `"name"`
	case "role":
		orderCol = `"role"`
	}
	dir := "ASC"
	if strings.EqualFold(params.SortDirection, "desc") {
		dir = "DESC"
	}

	tbl := quoteIdent(p.schema.Users)
	search := strings.TrimSpace(params.SearchValue)
	var total int
	var rows *sql.Rows
	var err error
	if search != "" {
		like := "%" + escapeLikePattern(search) + "%"
		if err := p.db.QueryRowContext(ctx,
			fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE "email" ILIKE $1 ESCAPE '\' OR "name" ILIKE $1 ESCAPE '\' OR COALESCE("username", '') ILIKE $1 ESCAPE '\'`, tbl),
			like,
		).Scan(&total); err != nil {
			return ListUsersResult{}, err
		}
		rows, err = p.db.QueryContext(ctx,
			fmt.Sprintf(`SELECT %s FROM %s WHERE "email" ILIKE $1 ESCAPE '\' OR "name" ILIKE $1 ESCAPE '\' OR COALESCE("username", '') ILIKE $1 ESCAPE '\' ORDER BY %s %s, "id" ASC LIMIT $2 OFFSET $3`, p.userSelectCols(), tbl, orderCol, dir),
			like, limit, offset,
		)
	} else {
		if err := p.db.QueryRowContext(ctx, fmt.Sprintf(`SELECT COUNT(*) FROM %s`, tbl)).Scan(&total); err != nil {
			return ListUsersResult{}, err
		}
		rows, err = p.db.QueryContext(ctx,
			fmt.Sprintf(`SELECT %s FROM %s ORDER BY %s %s, "id" ASC LIMIT $1 OFFSET $2`, p.userSelectCols(), tbl, orderCol, dir),
			limit, offset,
		)
	}
	if err != nil {
		return ListUsersResult{}, err
	}
	defer rows.Close()

	users := make([]User, 0)
	for rows.Next() {
		u, err := scanPGUser(rows)
		if err != nil {
			return ListUsersResult{}, err
		}
		users = append(users, *u)
	}
	if err := rows.Err(); err != nil {
		return ListUsersResult{}, err
	}
	return ListUsersResult{
		Users:  users,
		Total:  total,
		Limit:  limit,
		Offset: offset,
	}, nil
}

func scanPGAccount(row rowScanner) (*Account, error) {
	var a Account
	var pw, at, rt, idt, scope sql.NullString
	var updatedAt sql.NullTime
	err := row.Scan(&a.ID, &a.AccountID, &a.ProviderID, &a.UserID, &pw, &at, &rt, &idt, &scope, &a.CreatedAt, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if pw.Valid {
		s := pw.String
		a.Password = &s
	}
	if at.Valid {
		s := at.String
		a.AccessToken = &s
	}
	if rt.Valid {
		s := rt.String
		a.RefreshToken = &s
	}
	if idt.Valid {
		s := idt.String
		a.IDToken = &s
	}
	if scope.Valid {
		s := scope.String
		a.Scope = &s
	}
	if updatedAt.Valid {
		a.UpdatedAt = updatedAt.Time
	} else {
		a.UpdatedAt = a.CreatedAt
	}
	return &a, nil
}

const pgAccountCols = `"id", "accountId", "providerId", "userId", "password", "accessToken", "refreshToken", "idToken", "scope", "createdAt", "updatedAt"`

func (p *PostgresStore) CreateAccount(ctx context.Context, account *Account) error {
	q := fmt.Sprintf(`INSERT INTO %s (%s) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		quoteIdent(p.schema.Accounts), pgAccountCols)
	_, err := p.db.ExecContext(ctx, q,
		account.ID, account.AccountID, account.ProviderID, account.UserID,
		account.Password, account.AccessToken, account.RefreshToken, account.IDToken, account.Scope,
		account.CreatedAt, account.UpdatedAt,
	)
	if isUniqueViolation(err) {
		return ErrConflict
	}
	return err
}

func (p *PostgresStore) GetCredentialAccount(ctx context.Context, userID string) (*Account, error) {
	q := fmt.Sprintf(`SELECT %s FROM %s WHERE "userId" = $1 AND "providerId" = 'credential' LIMIT 1`,
		pgAccountCols, quoteIdent(p.schema.Accounts))
	return scanPGAccount(p.db.QueryRowContext(ctx, q, userID))
}

func (p *PostgresStore) GetOAuthAccount(ctx context.Context, providerID, accountID string) (*Account, error) {
	q := fmt.Sprintf(`SELECT %s FROM %s WHERE "providerId" = $1 AND "accountId" = $2 LIMIT 1`,
		pgAccountCols, quoteIdent(p.schema.Accounts))
	return scanPGAccount(p.db.QueryRowContext(ctx, q, providerID, accountID))
}

func (p *PostgresStore) GetUserOAuthAccount(ctx context.Context, userID, providerID string) (*Account, error) {
	q := fmt.Sprintf(`SELECT %s FROM %s WHERE "userId" = $1 AND "providerId" = $2 LIMIT 1`,
		pgAccountCols, quoteIdent(p.schema.Accounts))
	return scanPGAccount(p.db.QueryRowContext(ctx, q, userID, providerID))
}

func (p *PostgresStore) ListAccountsByUser(ctx context.Context, userID string) ([]Account, error) {
	q := fmt.Sprintf(`SELECT %s FROM %s WHERE "userId" = $1 ORDER BY "createdAt" ASC`,
		pgAccountCols, quoteIdent(p.schema.Accounts))
	rows, err := p.db.QueryContext(ctx, q, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Account, 0)
	for rows.Next() {
		a, err := scanPGAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateAccountPassword(ctx context.Context, accountID, passwordHash string, updatedAt time.Time) error {
	q := fmt.Sprintf(`UPDATE %s SET "password" = $1, "updatedAt" = $2 WHERE "id" = $3`, quoteIdent(p.schema.Accounts))
	res, err := p.db.ExecContext(ctx, q, passwordHash, updatedAt, accountID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) UpdateAccountTokens(ctx context.Context, accountID string, accountExternalID, accessToken, refreshToken, idToken, scope *string, updatedAt time.Time) error {
	q := fmt.Sprintf(`
		UPDATE %s
		SET "accountId" = COALESCE($1, "accountId"),
		    "accessToken" = COALESCE($2, "accessToken"),
		    "refreshToken" = COALESCE($3, "refreshToken"),
		    "idToken" = COALESCE($4, "idToken"),
		    "scope" = COALESCE($5, "scope"),
		    "updatedAt" = $6
		WHERE "id" = $7
	`, quoteIdent(p.schema.Accounts))
	res, err := p.db.ExecContext(ctx, q, accountExternalID, accessToken, refreshToken, idToken, scope, updatedAt, accountID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) DeleteAccount(ctx context.Context, userID, providerID string) error {
	q := fmt.Sprintf(`DELETE FROM %s WHERE "userId" = $1 AND "providerId" = $2`, quoteIdent(p.schema.Accounts))
	res, err := p.db.ExecContext(ctx, q, userID, providerID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) DeleteUserAccounts(ctx context.Context, userID string) error {
	q := fmt.Sprintf(`DELETE FROM %s WHERE "userId" = $1`, quoteIdent(p.schema.Accounts))
	_, err := p.db.ExecContext(ctx, q, userID)
	return err
}

const pgSessionCols = `"id", "token", "userId", "expiresAt", "ipAddress", "userAgent", "impersonatedBy", "createdAt", "updatedAt"`

func scanPGSession(row rowScanner) (*Session, error) {
	var s Session
	var ip, ua, imp sql.NullString
	var updatedAt sql.NullTime
	err := row.Scan(&s.ID, &s.Token, &s.UserID, &s.ExpiresAt, &ip, &ua, &imp, &s.CreatedAt, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if ip.Valid {
		v := ip.String
		s.IPAddress = &v
	}
	if ua.Valid {
		v := ua.String
		s.UserAgent = &v
	}
	if imp.Valid {
		v := imp.String
		s.ImpersonatedBy = &v
	}
	if updatedAt.Valid {
		s.UpdatedAt = updatedAt.Time
	} else {
		s.UpdatedAt = s.CreatedAt
	}
	return &s, nil
}

func (p *PostgresStore) CreateSession(ctx context.Context, session *Session) error {
	q := fmt.Sprintf(`INSERT INTO %s (%s) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		quoteIdent(p.schema.Sessions), pgSessionCols)
	_, err := p.db.ExecContext(ctx, q,
		session.ID, session.Token, session.UserID, session.ExpiresAt,
		session.IPAddress, session.UserAgent, session.ImpersonatedBy,
		session.CreatedAt, session.UpdatedAt,
	)
	return err
}

func (p *PostgresStore) GetSessionByToken(ctx context.Context, token string) (*Session, error) {
	q := fmt.Sprintf(`SELECT %s FROM %s WHERE "token" = $1 LIMIT 1`, pgSessionCols, quoteIdent(p.schema.Sessions))
	return scanPGSession(p.db.QueryRowContext(ctx, q, token))
}

func (p *PostgresStore) ListSessionsByUser(ctx context.Context, userID string, now time.Time) ([]Session, error) {
	q := fmt.Sprintf(`SELECT %s FROM %s WHERE "userId" = $1 AND "expiresAt" > $2 ORDER BY "createdAt" DESC`,
		pgSessionCols, quoteIdent(p.schema.Sessions))
	rows, err := p.db.QueryContext(ctx, q, userID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Session, 0)
	for rows.Next() {
		s, err := scanPGSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *s)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateSessionExpiry(ctx context.Context, sessionID string, expiresAt, updatedAt time.Time) error {
	q := fmt.Sprintf(`UPDATE %s SET "expiresAt" = $1, "updatedAt" = $2 WHERE "id" = $3`, quoteIdent(p.schema.Sessions))
	_, err := p.db.ExecContext(ctx, q, expiresAt, updatedAt, sessionID)
	return err
}

func (p *PostgresStore) DeleteSessionByToken(ctx context.Context, token string) error {
	q := fmt.Sprintf(`DELETE FROM %s WHERE "token" = $1`, quoteIdent(p.schema.Sessions))
	_, err := p.db.ExecContext(ctx, q, token)
	return err
}

func (p *PostgresStore) DeleteSessionByID(ctx context.Context, id string) error {
	q := fmt.Sprintf(`DELETE FROM %s WHERE "id" = $1`, quoteIdent(p.schema.Sessions))
	_, err := p.db.ExecContext(ctx, q, id)
	return err
}

func (p *PostgresStore) DeleteUserSessions(ctx context.Context, userID string) error {
	q := fmt.Sprintf(`DELETE FROM %s WHERE "userId" = $1`, quoteIdent(p.schema.Sessions))
	_, err := p.db.ExecContext(ctx, q, userID)
	return err
}

func (p *PostgresStore) DeleteOtherUserSessions(ctx context.Context, userID, keepToken string) error {
	q := fmt.Sprintf(`DELETE FROM %s WHERE "userId" = $1 AND "token" <> $2`, quoteIdent(p.schema.Sessions))
	_, err := p.db.ExecContext(ctx, q, userID, keepToken)
	return err
}

const pgVerificationCols = `"id", "identifier", "value", "expiresAt", "createdAt", "updatedAt"`

func scanPGVerification(row rowScanner) (*Verification, error) {
	var v Verification
	var updatedAt sql.NullTime
	err := row.Scan(&v.ID, &v.Identifier, &v.Value, &v.ExpiresAt, &v.CreatedAt, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if updatedAt.Valid {
		v.UpdatedAt = updatedAt.Time
	} else {
		v.UpdatedAt = v.CreatedAt
	}
	return &v, nil
}

func (p *PostgresStore) CreateVerification(ctx context.Context, v *Verification) error {
	q := fmt.Sprintf(`INSERT INTO %s (%s) VALUES ($1,$2,$3,$4,$5,$6)`,
		quoteIdent(p.schema.Verifications), pgVerificationCols)
	_, err := p.db.ExecContext(ctx, q, v.ID, v.Identifier, v.Value, v.ExpiresAt, v.CreatedAt, v.UpdatedAt)
	return err
}

func (p *PostgresStore) ConsumeVerification(ctx context.Context, identifier string, now time.Time) (*Verification, error) {
	q := fmt.Sprintf(`DELETE FROM %s WHERE "identifier" = $1 RETURNING %s`,
		quoteIdent(p.schema.Verifications), pgVerificationCols)
	v, err := scanPGVerification(p.db.QueryRowContext(ctx, q, identifier))
	if err != nil {
		return nil, err
	}
	if !v.ExpiresAt.After(now) {
		return nil, ErrTokenExpired
	}
	return v, nil
}

func (p *PostgresStore) GetVerification(ctx context.Context, identifier string) (*Verification, error) {
	q := fmt.Sprintf(`SELECT %s FROM %s WHERE "identifier" = $1 LIMIT 1`,
		pgVerificationCols, quoteIdent(p.schema.Verifications))
	return scanPGVerification(p.db.QueryRowContext(ctx, q, identifier))
}

func (p *PostgresStore) DeleteVerificationByID(ctx context.Context, id string) error {
	q := fmt.Sprintf(`DELETE FROM %s WHERE "id" = $1`, quoteIdent(p.schema.Verifications))
	_, err := p.db.ExecContext(ctx, q, id)
	return err
}

func (p *PostgresStore) DeleteVerificationsByIdentifier(ctx context.Context, identifier string) error {
	q := fmt.Sprintf(`DELETE FROM %s WHERE "identifier" = $1`, quoteIdent(p.schema.Verifications))
	_, err := p.db.ExecContext(ctx, q, identifier)
	return err
}

const pgAPIKeyCols = `"id", COALESCE("name", ''), COALESCE("start", ''), COALESCE("prefix", ''), "key", "userId", COALESCE("enabled", true), COALESCE("rateLimitEnabled", false), COALESCE("rateLimitTimeWindow", 0), COALESCE("rateLimitMax", 0), COALESCE("requestCount", 0), "lastRequest", "expiresAt", "permissions", "metadata", "createdAt", "updatedAt"`

func scanPGAPIKey(row rowScanner) (*APIKey, error) {
	var k APIKey
	var lastReq, exp, updatedAt sql.NullTime
	var perms, meta sql.NullString
	err := row.Scan(
		&k.ID, &k.Name, &k.Start, &k.Prefix, &k.KeyHash, &k.UserID,
		&k.Enabled, &k.RateLimitEnabled, &k.RateLimitTimeWindow, &k.RateLimitMax,
		&k.RequestCount, &lastReq, &exp, &perms, &meta, &k.CreatedAt, &updatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if lastReq.Valid {
		t := lastReq.Time
		k.LastRequest = &t
	}
	if exp.Valid {
		t := exp.Time
		k.ExpiresAt = &t
	}
	if perms.Valid && strings.TrimSpace(perms.String) != "" && json.Valid([]byte(perms.String)) {
		k.Permissions = json.RawMessage(perms.String)
	}
	if meta.Valid && strings.TrimSpace(meta.String) != "" && json.Valid([]byte(meta.String)) {
		k.Metadata = json.RawMessage(meta.String)
	}
	if updatedAt.Valid {
		k.UpdatedAt = updatedAt.Time
	} else {
		k.UpdatedAt = k.CreatedAt
	}
	return &k, nil
}

func nullableJSONString(raw json.RawMessage) *string {
	if len(raw) == 0 || strings.TrimSpace(string(raw)) == "" || strings.TrimSpace(string(raw)) == "null" {
		return nil
	}
	s := string(raw)
	return &s
}

func (p *PostgresStore) CreateAPIKey(ctx context.Context, key *APIKey) error {
	q := fmt.Sprintf(`
		INSERT INTO %s ("id", "name", "start", "prefix", "key", "userId", "enabled", "rateLimitEnabled", "rateLimitTimeWindow", "rateLimitMax", "requestCount", "expiresAt", "permissions", "metadata", "createdAt", "updatedAt")
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
	`, quoteIdent(p.schema.APIKeys))
	_, err := p.db.ExecContext(ctx, q,
		key.ID, key.Name, key.Start, key.Prefix, key.KeyHash, key.UserID,
		key.Enabled, key.RateLimitEnabled, key.RateLimitTimeWindow, key.RateLimitMax,
		key.RequestCount, key.ExpiresAt, nullableJSONString(key.Permissions), nullableJSONString(key.Metadata),
		key.CreatedAt, key.UpdatedAt,
	)
	return err
}

func (p *PostgresStore) GetAPIKeyByHash(ctx context.Context, keyHash string) (*APIKey, error) {
	q := fmt.Sprintf(`SELECT %s FROM %s WHERE "key" = $1 LIMIT 1`, pgAPIKeyCols, quoteIdent(p.schema.APIKeys))
	return scanPGAPIKey(p.db.QueryRowContext(ctx, q, keyHash))
}

func (p *PostgresStore) GetAPIKeyByID(ctx context.Context, userID, keyID string) (*APIKey, error) {
	q := fmt.Sprintf(`SELECT %s FROM %s WHERE "id" = $1 AND "userId" = $2 LIMIT 1`, pgAPIKeyCols, quoteIdent(p.schema.APIKeys))
	return scanPGAPIKey(p.db.QueryRowContext(ctx, q, keyID, userID))
}

func (p *PostgresStore) ListAPIKeysByUser(ctx context.Context, userID string) ([]APIKey, error) {
	q := fmt.Sprintf(`SELECT %s FROM %s WHERE "userId" = $1 ORDER BY "createdAt" DESC`, pgAPIKeyCols, quoteIdent(p.schema.APIKeys))
	rows, err := p.db.QueryContext(ctx, q, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]APIKey, 0)
	for rows.Next() {
		k, err := scanPGAPIKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *k)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateAPIKey(ctx context.Context, userID, keyID string, patch UpdateAPIKeyInput) (*APIKey, error) {
	sets := make([]string, 0, 6)
	args := make([]any, 0, 8)
	addSet := func(col string, val any) {
		args = append(args, val)
		sets = append(sets, fmt.Sprintf(`%s = $%d`, quoteIdent(col), len(args)))
	}
	if patch.Name != nil {
		addSet("name", *patch.Name)
	}
	if patch.Enabled != nil {
		addSet("enabled", *patch.Enabled)
	}
	if patch.ClearExpiresAt {
		sets = append(sets, `"expiresAt" = NULL`)
	} else if patch.ExpiresAt != nil {
		addSet("expiresAt", *patch.ExpiresAt)
	}
	if patch.Metadata != nil {
		addSet("metadata", nullableJSONString(patch.Metadata))
	}
	if patch.Permissions != nil {
		addSet("permissions", nullableJSONString(patch.Permissions))
	}
	updatedAt := patch.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	addSet("updatedAt", updatedAt)

	args = append(args, keyID, userID)
	q := fmt.Sprintf(`UPDATE %s SET %s WHERE "id" = $%d AND "userId" = $%d RETURNING %s`,
		quoteIdent(p.schema.APIKeys), strings.Join(sets, ", "), len(args)-1, len(args), pgAPIKeyCols)
	return scanPGAPIKey(p.db.QueryRowContext(ctx, q, args...))
}

func (p *PostgresStore) RecordAPIKeyUsage(ctx context.Context, keyID string, requestCount int, lastRequest time.Time) error {
	q := fmt.Sprintf(`UPDATE %s SET "requestCount" = $1, "lastRequest" = $2, "updatedAt" = $2 WHERE "id" = $3`, quoteIdent(p.schema.APIKeys))
	_, err := p.db.ExecContext(ctx, q, requestCount, lastRequest, keyID)
	return err
}

func (p *PostgresStore) DeleteAPIKey(ctx context.Context, userID, keyID string) error {
	q := fmt.Sprintf(`DELETE FROM %s WHERE "id" = $1 AND "userId" = $2`, quoteIdent(p.schema.APIKeys))
	res, err := p.db.ExecContext(ctx, q, keyID, userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrNotFound
	}
	return nil
}
