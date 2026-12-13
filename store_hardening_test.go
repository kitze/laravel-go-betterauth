package betterauth

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"
)

func checkHardeningConflicts[T any](t *testing.T, create func(context.Context, *T) error, records map[string]*T, first T, duplicates ...T) {
	t.Helper()
	ctx := context.Background()
	if err := create(ctx, &first); err != nil {
		t.Fatalf("initial %T creation: %v", first, err)
	}
	if records["original"] == nil {
		t.Fatalf("initial %T not stored", first)
	}
	before := *records["original"]
	for i := range duplicates {
		if err := create(ctx, &duplicates[i]); !errors.Is(err, ErrConflict) {
			t.Errorf("%T duplicate %d: got %v, want ErrConflict", first, i, err)
		}
		if len(records) != 1 || !reflect.DeepEqual(records["original"], &before) {
			t.Errorf("%T duplicate %d changed stored records", first, i)
		}
	}
}

func TestMemoryStoreCreateConflicts(t *testing.T) {
	m := NewMemoryStore()
	t.Run("user ID", func(t *testing.T) {
		checkHardeningConflicts(t, m.CreateUser, m.users,
			User{ID: "original", Email: "first@example.com"},
			User{ID: "original", Email: "second@example.com"},
		)
	})
	t.Run("account ID", func(t *testing.T) {
		checkHardeningConflicts(t, m.CreateAccount, m.accounts,
			Account{ID: "original", UserID: "first"},
			Account{ID: "original", UserID: "second"},
		)
	})
	t.Run("session ID and token", func(t *testing.T) {
		checkHardeningConflicts(t, m.CreateSession, m.sessions,
			Session{ID: "original", Token: "first-token"},
			Session{ID: "original", Token: "second-token"},
			Session{ID: "other", Token: "first-token"},
		)
	})
	t.Run("verification ID", func(t *testing.T) {
		checkHardeningConflicts(t, m.CreateVerification, m.verifications,
			Verification{ID: "original", Identifier: "first"},
			Verification{ID: "original", Identifier: "second"},
		)
	})
	t.Run("API key ID and hash", func(t *testing.T) {
		checkHardeningConflicts(t, m.CreateAPIKey, m.apiKeys,
			APIKey{ID: "original", KeyHash: "first-hash"},
			APIKey{ID: "original", KeyHash: "second-hash"},
			APIKey{ID: "other", KeyHash: "first-hash"},
		)
	})
}

func TestMemoryStoreAllowsEmptyTokenAndKeyHash(t *testing.T) {
	ctx := context.Background()
	m := NewMemoryStore()
	for _, id := range []string{"first", "second"} {
		if err := m.CreateSession(ctx, &Session{ID: id}); err != nil {
			t.Fatalf("session %q with empty token: %v", id, err)
		}
		if err := m.CreateAPIKey(ctx, &APIKey{ID: id}); err != nil {
			t.Fatalf("API key %q with empty hash: %v", id, err)
		}
	}
}

func TestMemoryStoreUpdateUserConflictIsAtomic(t *testing.T) {
	ctx := context.Background()
	m := NewMemoryStore()
	alice, bob := "alice", "bob"
	for _, user := range []*User{
		{ID: "a", Name: "Alice", Email: "alice@example.com", Username: &alice},
		{ID: "b", Name: "Bob", Email: "bob@example.com", Username: &bob},
	} {
		if err := m.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
	}
	before, err := m.GetUserByID(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	name := "Changed"
	for _, tc := range []struct {
		name, email, username string
	}{
		{"username conflict", "new@example.com", " BOB "},
		{"email conflict", " BOB@EXAMPLE.COM ", "newusername"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := m.UpdateUser(ctx, "a", UpdateUserInput{
				Name: &name, Email: &tc.email, Username: &tc.username,
				UpdatedAt: time.Unix(100, 0).UTC(),
			})
			if got != nil || !errors.Is(err, ErrConflict) {
				t.Fatalf("UpdateUser = (%v, %v), want (nil, ErrConflict)", got, err)
			}
			after, err := m.GetUserByID(ctx, "a")
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before, after) {
				t.Fatalf("conflicting update mutated user: before=%+v after=%+v", before, after)
			}
		})
	}
	email, username := " NEW@EXAMPLE.COM ", " NewUsername "
	got, err := m.UpdateUser(ctx, "a", UpdateUserInput{Email: &email, Username: &username})
	if err != nil {
		t.Fatal(err)
	}
	if got.Email != "new@example.com" || got.Username == nil || *got.Username != "newusername" {
		t.Fatalf("successful update did not normalize both fields: %+v", got)
	}
}

// The fake keeps one user row per test and checks SQL independently of userSelectCols.
const hardeningInsertColumns = `"id", "name", "email", "emailVerified", "image", "username", "displayUsername", "role", "banned", "banReason", "banExpires", "createdAt", "updatedAt", "timezone", "preferences"`

const hardeningSelectColumns = `"id", COALESCE("name", ''), "email", COALESCE("emailVerified", false), "image", "username", "displayUsername", COALESCE("role", 'user'), COALESCE("banned", false), "banReason", "banExpires", "createdAt", "updatedAt", COALESCE("timezone", ''), "preferences"`

const (
	hardeningUpdatedAt   = 12
	hardeningTimezone    = 13
	hardeningPreferences = 14
)

type hardeningDB struct {
	row hardeningRow
}

func (d *hardeningDB) Driver() driver.Driver { return d }

func (d *hardeningDB) Open(string) (driver.Conn, error) {
	return &hardeningConn{d}, nil
}

func (d *hardeningDB) Connect(context.Context) (driver.Conn, error) {
	return d.Open("")
}

type hardeningConn struct {
	*hardeningDB
}

func (*hardeningConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unexpected Prepare")
}

func (*hardeningConn) Close() error { return nil }

func (*hardeningConn) Begin() (driver.Tx, error) {
	return nil, errors.New("unexpected Begin")
}

func (c *hardeningConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	const want = `INSERT INTO "users" (` + hardeningInsertColumns + `) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`
	if strings.Join(strings.Fields(query), " ") != want || len(args) != 15 {
		return nil, fmt.Errorf("unexpected INSERT with %d arguments: %s", len(args), query)
	}
	c.row = make(hardeningRow, len(args))
	for i, arg := range args {
		c.row[i] = arg.Value
	}
	return driver.RowsAffected(1), nil
}

func (c *hardeningConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	const selectByID = `SELECT ` + hardeningSelectColumns + ` FROM "users" WHERE "id" = $1 LIMIT 1`
	const updateSettings = `UPDATE "users" SET "timezone" = $1, "preferences" = $2, "updatedAt" = $3 WHERE "id" = $4 RETURNING ` + hardeningSelectColumns
	const updateTimestamp = `UPDATE "users" SET "updatedAt" = $1 WHERE "id" = $2 RETURNING ` + hardeningSelectColumns
	if len(c.row) == 0 || len(args) == 0 || args[len(args)-1].Value != c.row[0] {
		return nil, errors.New("missing or incorrect user ID argument")
	}
	switch {
	case query == selectByID && len(args) == 1:
	case query == updateSettings && len(args) == 4:
		c.row[hardeningTimezone] = args[0].Value
		c.row[hardeningPreferences] = args[1].Value
		c.row[hardeningUpdatedAt] = args[2].Value
	case query == updateTimestamp && len(args) == 2:
		c.row[hardeningUpdatedAt] = args[0].Value
	default:
		return nil, fmt.Errorf("unexpected query with %d arguments: %s", len(args), query)
	}
	row := append(hardeningRow(nil), c.row...)
	if row[hardeningTimezone] == nil {
		row[hardeningTimezone] = ""
	}
	return &row, nil
}

type hardeningRow []driver.Value

func (*hardeningRow) Columns() []string {
	return strings.Split(strings.ReplaceAll(hardeningInsertColumns, `"`, ""), ", ")
}

func (*hardeningRow) Close() error { return nil }

func (r *hardeningRow) Next(dest []driver.Value) error {
	if *r == nil {
		return io.EOF
	}
	copy(dest, *r)
	*r = nil
	return nil
}

func newHardeningPostgres(t *testing.T) (*PostgresStore, *hardeningDB) {
	t.Helper()
	fake := &hardeningDB{}
	db := sql.OpenDB(fake)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	store := &PostgresStore{db: db}
	store.schema.Users = "users"
	return store, fake
}

func TestPostgresStoreUserSettingsRoundTrip(t *testing.T) {
	ctx := context.Background()
	store, _ := newHardeningPostgres(t)
	now := time.Unix(1700000000, 0).UTC()
	wantTimezone := "Europe/Paris"
	wantPreferences := json.RawMessage(`{"theme":"dark","notifications":true}`)
	user := &User{
		ID: "user-1", Email: "test@example.com", Role: "user",
		Timezone: wantTimezone, Preferences: wantPreferences,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	check := func(got *User, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if got == nil || got.ID != user.ID || got.Timezone != wantTimezone || !reflect.DeepEqual(got.Preferences, wantPreferences) {
			t.Fatalf("got %+v, want ID=%q timezone=%q preferences=%s", got, user.ID, wantTimezone, wantPreferences)
		}
	}
	check(store.GetUserByID(ctx, user.ID))

	timezone := "  Asia/Tokyo  "
	wantTimezone = "Asia/Tokyo"
	wantPreferences = json.RawMessage(`{"theme":"light","notifications":false}`)
	check(store.UpdateUser(ctx, user.ID, UpdateUserInput{
		Timezone: &timezone, Preferences: wantPreferences, UpdatedAt: now.Add(time.Hour),
	}))
	check(store.GetUserByID(ctx, user.ID))

	// Omitted timezone and empty preferences must leave existing settings intact.
	check(store.UpdateUser(ctx, user.ID, UpdateUserInput{
		Preferences: json.RawMessage{}, UpdatedAt: now.Add(2 * time.Hour),
	}))
	check(store.GetUserByID(ctx, user.ID))
}

func TestPostgresStoreNullAndEmptyUserSettings(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name        string
		preferences json.RawMessage
	}{
		{"nil", nil},
		{"empty", json.RawMessage{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, fake := newHardeningPostgres(t)
			user := &User{ID: "user-1", Email: "test@example.com", Preferences: tc.preferences}
			if err := store.CreateUser(ctx, user); err != nil {
				t.Fatal(err)
			}
			if got := fake.row[hardeningPreferences]; got != nil {
				t.Fatalf("INSERT preferences = %#v, want SQL NULL", got)
			}
			fake.row[hardeningTimezone] = nil
			for _, value := range []driver.Value{nil, []byte{}, ""} {
				fake.row[hardeningPreferences] = value
				got, err := store.GetUserByID(ctx, user.ID)
				if err != nil {
					t.Fatal(err)
				}
				if got.Timezone != "" || got.Preferences != nil {
					t.Fatalf("SQL preferences %#v: got timezone=%q preferences=%#v, want empty timezone and nil preferences", value, got.Timezone, got.Preferences)
				}
			}
		})
	}
}
