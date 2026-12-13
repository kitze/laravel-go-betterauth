package betterauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type failingImportSink struct {
	upsertErr  error
	upsertHits int
}

func (f *failingImportSink) UpsertUser(_ context.Context, u NormalizedUser) (string, bool, error) {
	f.upsertHits++
	if f.upsertErr != nil {
		return "", false, f.upsertErr
	}
	return "tgt_" + u.LegacyID, true, nil
}
func (f *failingImportSink) StoreLegacyHash(context.Context, string, string) (bool, error) {
	return true, nil
}
func (f *failingImportSink) UpsertSocialAccount(context.Context, string, NormalizedSocialAccount) (bool, error) {
	return true, nil
}
func (f *failingImportSink) UpsertAPIKey(context.Context, string, NormalizedAPIKey) (bool, error) {
	return true, nil
}
func (f *failingImportSink) UpsertTodo(context.Context, string, NormalizedTodo) (bool, error) {
	return true, nil
}
func (f *failingImportSink) UpsertUserSecret(context.Context, string, NormalizedUserSecret) (bool, error) {
	return true, nil
}

func TestImporterStrictErrorsDryRunOrphansPolarTimestampsAndAliases(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. DefaultImportConfig (SkipInvalid=true) propagates DB/context errors, only skips ErrInvalidImportRecord.
	bundle := &ExportBundle{
		Users: []ExportUserRecord{{ID: "u1", Email: "u1@example.com"}},
	}
	for _, infraErr := range []error{context.Canceled, context.DeadlineExceeded, errors.New("connection refused")} {
		sink := &failingImportSink{upsertErr: infraErr}
		if _, err := ImportBundle(ctx, DefaultImportConfig(), bundle, sink); !errors.Is(err, infraErr) {
			t.Fatalf("expected infra error %v to propagate under DefaultImportConfig, got %v", infraErr, err)
		}
	}
	invalidSink := &failingImportSink{upsertErr: ErrInvalidImportRecord}
	repInvalid, err := ImportBundle(ctx, DefaultImportConfig(), bundle, invalidSink)
	if err != nil || repInvalid.UsersInvalid != 1 {
		t.Fatalf("expected ErrInvalidImportRecord to be skipped, got rep=%+v err=%v", repInvalid, err)
	}

	// 2. SkipInvalid=false aborts before calling sink when source bundle has invalid rows.
	strictCfg := DefaultImportConfig()
	strictCfg.SkipInvalid = false
	mixed := &ExportBundle{
		Users: []ExportUserRecord{
			{ID: "u1", Email: "u1@example.com"},
			{ID: "u2", Email: "not-an-email"},
		},
	}
	strictSink := &failingImportSink{}
	if _, err := ImportBundle(ctx, strictCfg, mixed, strictSink); !errors.Is(err, ErrInvalidImportRecord) || strictSink.upsertHits != 0 {
		t.Fatalf("SkipInvalid=false should abort before sink: err=%v hits=%d", err, strictSink.upsertHits)
	}

	// 3. Dry-run matches real persistence by skipping orphaned child records.
	orphanBundle := &ExportBundle{
		Users: []ExportUserRecord{
			{ID: "u1", Email: "u1@example.com"},
			{ID: "u_bad", Email: "bad"},
		},
		Accounts: []ExportAccountRecord{
			{UserID: "u1", ProviderID: "github", AccountID: "gh1"},
			{UserID: "u_bad", ProviderID: "github", AccountID: "gh2"},
			{UserID: "u_missing", ProviderID: "github", AccountID: "gh3"},
		},
		Todos: []ExportTodoRecord{
			{ID: "t1", UserID: "u1", Title: "valid"},
			{ID: "t2", UserID: "u_missing", Title: "orphan"},
		},
	}
	dryCfg := DefaultImportConfig()
	dryCfg.DryRun = true
	dryRep, err := ImportBundle(ctx, dryCfg, orphanBundle, nil)
	if err != nil {
		t.Fatalf("dry run err: %v", err)
	}
	realRep, err := ImportBundle(ctx, DefaultImportConfig(), orphanBundle, &failingImportSink{})
	if err != nil {
		t.Fatalf("real run err: %v", err)
	}
	if dryRep.SocialAccountsImported != 1 || dryRep.SocialAccountsSkipped != 2 ||
		dryRep.TodosImported != 1 || dryRep.TodosSkipped != 1 ||
		dryRep.SocialAccountsImported != realRep.SocialAccountsImported ||
		dryRep.TodosImported != realRep.TodosImported {
		t.Fatalf("dry-run mismatch: dry=%+v real=%+v", dryRep, realRep)
	}
	if !strings.Contains(dryRep.Summary(), "dryRun=true") || !strings.Contains(dryRep.Summary(), "invalid=1") || !strings.Contains(dryRep.Summary(), "skipped=") {
		t.Fatalf("Summary() missing failure/dryRun details: %s", dryRep.Summary())
	}

	// 4. Polar IDs: overlong or control-char values are rejected (not truncated/replaced), omitted falls back.
	overlong := strings.Repeat("a", maxIDBytes+1)
	polarBundle := &ExportBundle{
		Users: []ExportUserRecord{
			{ID: "u_ok", Email: "ok@example.com"},
			{ID: "u_long", Email: "long@example.com", PolarExternalID: overlong},
			{ID: "u_ctrl", Email: "ctrl@example.com", PolarCustomerID: "bad\x00id"},
		},
	}
	norm, polarRep := NormalizeBundle(DefaultImportConfig(), polarBundle)
	if len(norm.Users) != 1 || norm.Users[0].PolarExternalID != "u_ok" || polarRep.UsersInvalid != 2 {
		t.Fatalf("polar ID validation failed: users=%+v rep=%+v", norm.Users, polarRep)
	}

	// 5. Historical millisecond timestamps (year 2000) & string normalization & invalid string rejection.
	var ts LenientTimestamp
	if err := json.Unmarshal([]byte(`946684800000`), &ts); err != nil || string(ts) != "2000-01-01T00:00:00Z" {
		t.Fatalf("historical ms timestamp = (%q, %v), want 2000-01-01T00:00:00Z", ts, err)
	}
	if err := json.Unmarshal([]byte(`"2026-01-02T03:04:05+02:00"`), &ts); err != nil || string(ts) != "2026-01-02T01:04:05Z" {
		t.Fatalf("RFC3339 offset normalization = (%q, %v)", ts, err)
	}
	if err := json.Unmarshal([]byte(`"not-a-timestamp"`), &ts); err == nil {
		t.Fatal("expected error for malformed timestamp string")
	}

	// 6. Conflicting boolean aliases preserve explicit false; ExportAPIKeyRecord reuse resets RequestCount;
	// ExportBundle deduplicates identical records across camelCase & snake_case keys.
	var uRec ExportUserRecord
	if err := json.Unmarshal([]byte(`{"id":"u1","email":"a@b.com","emailVerified":false,"email_verified":true}`), &uRec); err != nil {
		t.Fatalf("unmarshal user: %v", err)
	}
	if uRec.EmailVerified {
		t.Fatal("explicit emailVerified=false was overridden by email_verified=true")
	}
	var todoRec ExportTodoRecord
	if err := json.Unmarshal([]byte(`{"id":"t1","userId":"u1","title":"x","completed":false,"done":true}`), &todoRec); err != nil {
		t.Fatalf("unmarshal todo: %v", err)
	}
	if todoRec.Completed {
		t.Fatal("explicit completed=false was overridden by done=true")
	}
	var keyRec ExportAPIKeyRecord
	if err := json.Unmarshal([]byte(`{"id":"k1","requestCount":42}`), &keyRec); err != nil || keyRec.RequestCount != 42 {
		t.Fatalf("first key unmarshal: %+v (%v)", keyRec, err)
	}
	if err := json.Unmarshal([]byte(`{"id":"k2"}`), &keyRec); err != nil || keyRec.RequestCount != 0 {
		t.Fatalf("reused key retained previous RequestCount: %+v (%v)", keyRec, err)
	}
	var dupBundle ExportBundle
	dupJSON := `{"apiKeys":[{"id":"k1","userId":"u1","key":"h1"}],"api_keys":[{"id":"k1","userId":"u1","key":"h1"}]}`
	if err := json.Unmarshal([]byte(dupJSON), &dupBundle); err != nil || len(dupBundle.APIKeys) != 1 {
		t.Fatalf("ExportBundle duplicated apiKeys/api_keys: len=%d err=%v", len(dupBundle.APIKeys), err)
	}
}

type faultInjectStore struct {
	*MemoryStore
	failCreateSession  error
	failDeleteUser     error
	failGetCredAccount error
}

func (s *faultInjectStore) CreateSession(ctx context.Context, sess *Session) error {
	if s.failCreateSession != nil {
		return s.failCreateSession
	}
	return s.MemoryStore.CreateSession(ctx, sess)
}

func (s *faultInjectStore) DeleteUser(ctx context.Context, userID string) error {
	if s.failDeleteUser != nil {
		return s.failDeleteUser
	}
	return s.MemoryStore.DeleteUser(ctx, userID)
}

func (s *faultInjectStore) GetCredentialAccount(ctx context.Context, userID string) (*Account, error) {
	if s.failGetCredAccount != nil {
		return nil, s.failGetCredAccount
	}
	return s.MemoryStore.GetCredentialAccount(ctx, userID)
}

type badJSONMarshaler struct{}

func (badJSONMarshaler) MarshalJSON() ([]byte, error) { return nil, errors.New("marshal boom") }

func TestHandlersErrorsPasswordValidationCleanupOAuthURLAndResendQuota(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. writeAuthErr maps statusError / ErrEmailNotConfigured cleanly; writeJSON handles marshal error as 500 JSON.
	for _, tc := range []struct {
		err        error
		wantStatus int
	}{
		{ErrPasswordTooLong, http.StatusUnprocessableEntity},
		{ErrInvalidScryptHash, http.StatusUnprocessableEntity},
		{ErrScryptOverloaded, http.StatusServiceUnavailable},
		{ErrEmailNotConfigured, http.StatusServiceUnavailable},
	} {
		rec := httptest.NewRecorder()
		writeAuthErr(rec, tc.err)
		if rec.Code != tc.wantStatus {
			t.Fatalf("writeAuthErr(%v) status = %d, want %d", tc.err, rec.Code, tc.wantStatus)
		}
	}
	badRec := httptest.NewRecorder()
	writeJSON(badRec, http.StatusOK, badJSONMarshaler{})
	if badRec.Code != http.StatusInternalServerError || !strings.Contains(badRec.Body.String(), "INTERNAL_SERVER_ERROR") {
		t.Fatalf("writeJSON on marshal failure = (%d, %s)", badRec.Code, badRec.Body.String())
	}

	// 2. decodeJSONBody rejects trailing tokens (400) and >1MB payload (413).
	var dst map[string]any
	reqTrail := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"a":1}{"b":2}`))
	if err := decodeJSONBody(reqTrail, &dst); err == nil {
		t.Fatal("expected trailing JSON object to be rejected")
	}
	reqBig := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(bytes.Repeat([]byte("a"), maxAuthBodyBytes+10)))
	var ae *AuthError
	if err := decodeJSONBody(reqBig, &dst); !errors.As(err, &ae) || ae.Status != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body err = %v, want 413", err)
	}

	// 3. Bcrypt password length validation rejects 73-byte password with 400 PASSWORD_TOO_LONG.
	baseStore := NewMemoryStore()
	faultStore := &faultInjectStore{MemoryStore: baseStore}
	mgr := NewManager(faultStore, ManagerConfig{
		AppURL:                   "http://localhost:3000",
		Secret:                   "test-secret-32-bytes-minimum-key!",
		UseBcryptForNewPasswords: true,
		SendMail:                 func(context.Context, EmailMessage) error { return nil },
		OAuthProviders: map[string]OAuthProviderConfig{
			"custom": {
				ClientID: "cid",
				AuthURL:  "https://idp.example/auth?prompt=consent&tenant=acme",
			},
		},
	})

	longPwBody, _ := json.Marshal(map[string]string{
		"email":    "longpw@example.com",
		"password": strings.Repeat("p", 73),
		"name":     "Long",
	})
	reqLong := httptest.NewRequest(http.MethodPost, "/api/auth/sign-up/email", bytes.NewReader(longPwBody))
	reqLong.Header.Set("Origin", "http://localhost:3000")
	recLong := httptest.NewRecorder()
	mgr.ServeHTTP(recLong, reqLong)
	if recLong.Code != http.StatusBadRequest || !strings.Contains(recLong.Body.String(), "PASSWORD_TOO_LONG") {
		t.Fatalf("73-byte bcrypt signup = (%d, %s), want 400 PASSWORD_TOO_LONG", recLong.Code, recLong.Body.String())
	}

	// 4. CreateSession failure rolls back created user so retry does not hit USER_ALREADY_EXISTS.
	faultStore.failCreateSession = errors.New("session db down")
	signUpBody := `{"email":"retry@example.com","password":"password123","name":"Retry"}`
	reqFail := httptest.NewRequest(http.MethodPost, "/api/auth/sign-up/email", strings.NewReader(signUpBody))
	reqFail.Header.Set("Origin", "http://localhost:3000")
	recFail := httptest.NewRecorder()
	mgr.ServeHTTP(recFail, reqFail)
	if recFail.Code != http.StatusInternalServerError {
		t.Fatalf("failed session signup status = %d, want 500", recFail.Code)
	}
	faultStore.failCreateSession = nil
	reqRetry := httptest.NewRequest(http.MethodPost, "/api/auth/sign-up/email", strings.NewReader(signUpBody))
	reqRetry.Header.Set("Origin", "http://localhost:3000")
	recRetry := httptest.NewRecorder()
	mgr.ServeHTTP(recRetry, reqRetry)
	if recRetry.Code != http.StatusOK {
		t.Fatalf("retry signup after rollback = (%d, %s), want 200", recRetry.Code, recRetry.Body.String())
	}

	// 5. DB failure in GetCredentialAccount returns 500 instead of 401 invalid credentials.
	faultStore.failGetCredAccount = errors.New("db timeout")
	signInReq := httptest.NewRequest(http.MethodPost, "/api/auth/sign-in/email", strings.NewReader(`{"email":"retry@example.com","password":"password123"}`))
	signInReq.Header.Set("Origin", "http://localhost:3000")
	signInRec := httptest.NewRecorder()
	mgr.ServeHTTP(signInRec, signInReq)
	if signInRec.Code != http.StatusInternalServerError {
		t.Fatalf("GetCredentialAccount DB error = (%d, %s), want 500", signInRec.Code, signInRec.Body.String())
	}
	faultStore.failGetCredAccount = nil

	// 6. Admin remove-user returns 500 when DeleteUser fails (never reports success).
	adminUser := &User{ID: "adm_1", Email: "admin@example.com", Role: "admin", Name: "Admin", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	_ = baseStore.CreateUser(ctx, adminUser)
	adminEnv, err := mgr.CreateSession(ctx, adminUser.ID, nil, nil)
	if err != nil {
		t.Fatalf("admin CreateSession: %v", err)
	}
	targetUser, _ := baseStore.GetUserByEmail(ctx, "retry@example.com")
	faultStore.failDeleteUser = errors.New("fk delete failure")
	rmReq := httptest.NewRequest(http.MethodPost, "/api/auth/admin/remove-user", strings.NewReader(`{"userId":"`+targetUser.ID+`"}`))
	rmReq.Header.Set("Origin", "http://localhost:3000")
	rmReq.Header.Set("Authorization", "Bearer "+adminEnv.Session.Token)
	rmRec := httptest.NewRecorder()
	mgr.ServeHTTP(rmRec, rmReq)
	if rmRec.Code != http.StatusInternalServerError {
		t.Fatalf("admin remove-user with failing DeleteUser = (%d, %s), want 500", rmRec.Code, rmRec.Body.String())
	}
	faultStore.failDeleteUser = nil

	// 7. OAuth AuthURL with existing query parameters merges cleanly without double '?'.
	oauthReq := httptest.NewRequest(http.MethodPost, "/api/auth/sign-in/social", strings.NewReader(`{"provider":"custom"}`))
	oauthReq.Header.Set("Origin", "http://localhost:3000")
	oauthRec := httptest.NewRecorder()
	mgr.ServeHTTP(oauthRec, oauthReq)
	if oauthRec.Code != http.StatusOK {
		t.Fatalf("social start = (%d, %s)", oauthRec.Code, oauthRec.Body.String())
	}
	var oauthResp struct {
		URL string `json:"url"`
	}
	_ = json.Unmarshal(oauthRec.Body.Bytes(), &oauthResp)
	if strings.Count(oauthResp.URL, "?") != 1 {
		t.Fatalf("OAuth URL has malformed query string: %s", oauthResp.URL)
	}
	parsedAuthURL, err := url.Parse(oauthResp.URL)
	if err != nil || parsedAuthURL.Query().Get("prompt") != "consent" || parsedAuthURL.Query().Get("tenant") != "acme" || parsedAuthURL.Query().Get("client_id") != "cid" {
		t.Fatalf("OAuth URL missing merged params: %s", oauthResp.URL)
	}

	// 8. ComputeResendQuotaStatus picks the later of hourly release and cooldown expiry.
	baseTime := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	st := ComputeResendQuotaStatus(
		[]time.Time{baseTime.Add(-59*time.Minute - 50*time.Second), baseTime.Add(-10 * time.Second)},
		baseTime,
		60*time.Second,
		2,
	)
	if st.CanResend || st.CanResendAt == nil || *st.CanResendAt != baseTime.Add(50*time.Second).Format(time.RFC3339) {
		t.Fatalf("ComputeResendQuotaStatus = %+v, want CanResendAt=%s", st, baseTime.Add(50*time.Second).Format(time.RFC3339))
	}

	// 9. Email delivery helpers handle nil user without panicking.
	if err := mgr.IssueAndSendPasswordResetEmail(ctx, nil, "/reset"); err == nil {
		t.Fatal("expected error for nil user in IssueAndSendPasswordResetEmail")
	}
	if err := mgr.IssueAndSendChangeEmailConfirmation(ctx, nil, "new@example.com", "/settings"); err == nil {
		t.Fatal("expected error for nil user in IssueAndSendChangeEmailConfirmation")
	}

	// 10. HashScryptContext respects context cancellation when semaphore is saturated.
	fullSem := make(chan struct{}, 1)
	fullSem <- struct{}{}
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := hashScryptWithSem(canceledCtx, "password123", "0123456789abcdef", fullSem); !errors.Is(err, ErrScryptOverloaded) {
		t.Fatalf("hashScryptWithSem canceled err = %v, want ErrScryptOverloaded", err)
	}
}
