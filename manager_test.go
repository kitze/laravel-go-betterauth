package betterauth_test

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/kitze/laravel-go-betterauth"
)

// TestNewSessionCookieRawAvoidsDoubleEncodingInLaravelWeb is a regression test
// for the %3D -> %253D double-encoding bug when attaching Better Auth session
// cookies via go.laravel.com/web Response.WithCookie.
func TestNewSessionCookieRawAvoidsDoubleEncodingInLaravelWeb(t *testing.T) {
	t.Parallel()

	secret := "super-secret-key-for-laravel-web-cookie-test"
	token := "sess_raw_roundtrip_123456"

	// Verify both raw and single-encoded forms pass VerifyCookieValue directly.
	rawVal := betterauth.SignCookieValueRaw(token, secret)
	encVal := betterauth.SignCookieValue(token, secret)
	if !strings.HasSuffix(rawVal, "=") {
		t.Fatalf("expected raw signed cookie to end with '=', got %q", rawVal)
	}
	if !strings.HasSuffix(encVal, "%3D") {
		t.Fatalf("expected encoded signed cookie to end with '%%3D', got %q", encVal)
	}
	if got, ok := betterauth.VerifyCookieValue(rawVal, secret); !ok || got != token {
		t.Fatalf("VerifyCookieValue(raw) = (%q, %v), want (%q, true)", got, ok, token)
	}
	if got, ok := betterauth.VerifyCookieValue(encVal, secret); !ok || got != token {
		t.Fatalf("VerifyCookieValue(encoded) = (%q, %v), want (%q, true)", got, ok, token)
	}

	env := config.NewEnv(map[string]string{
		"APP_ENV":                   "testing",
		"APP_KEY":                   "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER":            "memory",
		"CACHE_STORE":               "memory",
		"BETTER_AUTH_SECRET":        secret,
		"BETTER_AUTH_COOKIE_PREFIX": "better-auth",
	})
	app, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   config.FromEnv(env),
		Packages: []laravel.Package{betterauth.New()},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Get("/set-raw", func(r *web.Request) *web.Response {
					c := betterauth.From(r).NewSessionCookieRaw(token, betterauth.CookieOptions{})
					return web.Text("ok").WithCookie(c)
				})
				route.Get("/set-encoded-bug", func(r *web.Request) *web.Response {
					c := betterauth.From(r).NewSessionCookie(token, betterauth.CookieOptions{})
					return web.Text("ok").WithCookie(c)
				})
				route.Get("/whoami", func(r *web.Request) *web.Response {
					// Check BOTH net/http raw request cookie (single-encoded on wire)
					// AND Laravel web.Request.CookieValue (unescaped raw value).
					tokHTTP, _, okHTTP := betterauth.From(r).ExtractSessionToken(r.Request)
					tokWeb, okWeb := betterauth.VerifyCookieValue(r.CookieValue("better-auth.session_token"), secret)
					if !okHTTP || !okWeb || tokHTTP != token || tokWeb != token {
						return web.Text("fail").WithStatus(http.StatusUnauthorized)
					}
					return web.Text("ok:" + tokHTTP)
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	// 1. Demonstrate why NewSessionCookieRaw exists: NewSessionCookie + WithCookie double-encodes %3D -> %253D.
	recBug := httptest.NewRecorder()
	app.ServeHTTP(recBug, httptest.NewRequest(http.MethodGet, "http://localhost/set-encoded-bug", nil))
	if !strings.Contains(recBug.Header().Get("Set-Cookie"), "%253D") {
		t.Fatalf("expected legacy NewSessionCookie + WithCookie to demonstrate %%253D double encoding, got %q", recBug.Header().Get("Set-Cookie"))
	}

	// 2. NewSessionCookieRaw + WithCookie produces exact Better Auth single-encoded wire cookie (%3D, never %253D).
	recRaw := httptest.NewRecorder()
	app.ServeHTTP(recRaw, httptest.NewRequest(http.MethodGet, "http://localhost/set-raw", nil))
	setCookie := recRaw.Header().Get("Set-Cookie")
	if strings.Contains(setCookie, "%253D") {
		t.Fatalf("NewSessionCookieRaw + WithCookie must NEVER double-encode %%253D, got %q", setCookie)
	}
	if !strings.Contains(setCookie, encVal) {
		t.Fatalf("expected wire Set-Cookie to contain exact Better Auth encoded value %q, got %q", encVal, setCookie)
	}

	// 3. Round-trip the wire cookie back into /whoami.
	cookies := recRaw.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected Set-Cookie cookie in response")
	}
	reqWho := httptest.NewRequest(http.MethodGet, "http://localhost/whoami", nil)
	reqWho.AddCookie(cookies[0])
	recWho := httptest.NewRecorder()
	app.ServeHTTP(recWho, reqWho)
	if recWho.Code != http.StatusOK || recWho.Body.String() != "ok:"+token {
		t.Fatalf("whoami round-trip status=%d body=%q", recWho.Code, recWho.Body.String())
	}
}

// recordingStore wraps MemoryStore to assert strict FK-safe delete ordering during signup rollback.
type recordingStore struct {
	*betterauth.MemoryStore
	mu  sync.Mutex
	ops []string
}

func (r *recordingStore) record(op string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ops = append(r.ops, op)
}

func (r *recordingStore) DeleteUserAccounts(ctx context.Context, userID string) error {
	r.record("delete_accounts")
	return r.MemoryStore.DeleteUserAccounts(ctx, userID)
}

func (r *recordingStore) DeleteVerificationByID(ctx context.Context, id string) error {
	r.record("delete_verification_by_id")
	return r.MemoryStore.DeleteVerificationByID(ctx, id)
}

func (r *recordingStore) DeleteVerificationsByIdentifier(ctx context.Context, identifier string) error {
	r.record("delete_verifications_by_identifier")
	return r.MemoryStore.DeleteVerificationsByIdentifier(ctx, identifier)
}

func (r *recordingStore) DeleteUser(ctx context.Context, id string) error {
	r.record("delete_user")
	return r.MemoryStore.DeleteUser(ctx, id)
}

func doJSON(t *testing.T, h http.Handler, method, path string, body any, cookies []*http.Cookie, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode json: %v", err)
		}
	}
	req := httptest.NewRequest(method, "https://app.example.com"+path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Origin", "https://app.example.com")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestSignUpDisableHookAndFKSafeRollback(t *testing.T) {
	t.Parallel()

	// 1. DisableSignUp blocks registration with 403.
	disabledMgr := betterauth.NewManager(betterauth.NewMemoryStore(), betterauth.ManagerConfig{
		AppURL:        "https://app.example.com",
		Secret:        "test-secret-0123456789abcdef",
		DisableSignUp: true,
	})
	rec := doJSON(t, disabledMgr, http.MethodPost, "/api/auth/sign-up/email", map[string]any{
		"email": "blocked@example.com", "password": "Password123!", "name": "Blocked",
	}, nil, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("DisableSignUp status = %d, want 403; body=%s", rec.Code, rec.Body.String())
	}

	// 2. Failing mailer triggers FK-safe rollback (account & verification deleted BEFORE user) AND rolls back resend quota!
	recStore := &recordingStore{MemoryStore: betterauth.NewMemoryStore()}
	hookCalls := 0
	mailShouldFail := true
	var sentEmails []betterauth.EmailMessage
	mgr := betterauth.NewManager(recStore, betterauth.ManagerConfig{
		AppURL:                   "https://app.example.com",
		Secret:                   "test-secret-0123456789abcdef",
		RequireEmailVerification: true,
		UserCreateAfter: func(_ context.Context, _ *betterauth.User) error {
			hookCalls++
			return nil
		},
		SendMail: func(_ context.Context, msg betterauth.EmailMessage) error {
			if mailShouldFail {
				return errors.New("smtp 503 unavailable")
			}
			sentEmails = append(sentEmails, msg)
			return nil
		},
	})

	recFail := doJSON(t, mgr, http.MethodPost, "/api/auth/sign-up/email", map[string]any{
		"email": "alice@example.com", "password": "Password123!", "name": "Alice",
	}, nil, nil)
	if recFail.Code != http.StatusInternalServerError {
		t.Fatalf("failed mailer signup status = %d, want 500; body=%s", recFail.Code, recFail.Body.String())
	}
	if hookCalls != 1 {
		t.Fatalf("UserCreateAfter hookCalls = %d, want 1", hookCalls)
	}
	if _, err := recStore.GetUserByEmail(context.Background(), "alice@example.com"); !errors.Is(err, betterauth.ErrNotFound) {
		t.Fatalf("expected rolled-back user to be deleted, got err=%v", err)
	}

	// Verify strict FK delete order: delete_accounts and delete_verification BEFORE delete_user.
	idxAcc, idxVer, idxUser := -1, -1, -1
	for i, op := range recStore.ops {
		switch op {
		case "delete_accounts":
			if idxAcc == -1 {
				idxAcc = i
			}
		case "delete_verification_by_id":
			if idxVer == -1 {
				idxVer = i
			}
		case "delete_user":
			idxUser = i
		}
	}
	if idxAcc < 0 || idxVer < 0 || idxUser < 0 || idxAcc > idxUser || idxVer > idxUser {
		t.Fatalf("FK rollback order invalid: ops=%v", recStore.ops)
	}

	// Quota must also have been rolled back so retry succeeds immediately once mailer recovers!
	mailShouldFail = false
	recOK := doJSON(t, mgr, http.MethodPost, "/api/auth/sign-up/email", map[string]any{
		"email": "alice@example.com", "password": "Password123!", "name": "Alice",
	}, nil, nil)
	if recOK.Code != http.StatusOK {
		t.Fatalf("retry signup after recovery status = %d, want 200; body=%s", recOK.Code, recOK.Body.String())
	}
	if len(sentEmails) != 1 || !strings.HasPrefix(sentEmails[0].ActionURL, "https://app.example.com/api/auth/verify-email?") {
		t.Fatalf("unexpected verification email: %+v", sentEmails)
	}

	// 3. Failing UserCreateAfter hook rolls back user and account.
	hookErrStore := &recordingStore{MemoryStore: betterauth.NewMemoryStore()}
	hookErrMgr := betterauth.NewManager(hookErrStore, betterauth.ManagerConfig{
		AppURL: "https://app.example.com",
		Secret: "test-secret-0123456789abcdef",
		UserCreateAfter: func(_ context.Context, _ *betterauth.User) error {
			return &betterauth.AuthError{Status: http.StatusConflict, Code: "HOOK_REJECTED", Message: "hook failed"}
		},
	})
	recHook := doJSON(t, hookErrMgr, http.MethodPost, "/api/auth/sign-up/email", map[string]any{
		"email": "bob@example.com", "password": "Password123!", "name": "Bob",
	}, nil, nil)
	if recHook.Code != http.StatusConflict {
		t.Fatalf("hook failure status = %d, want 409", recHook.Code)
	}
	if _, err := hookErrStore.GetUserByEmail(context.Background(), "bob@example.com"); !errors.Is(err, betterauth.ErrNotFound) {
		t.Fatalf("expected user rolled back on hook failure, err=%v", err)
	}
}

func TestSignInEmailUsernameSignOutAndSlidingSession(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	mgr := betterauth.NewManager(betterauth.NewMemoryStore(), betterauth.ManagerConfig{
		AppURL: "https://app.example.com",
		Secret: "test-secret-sliding-session-012345",
		Now:    func() time.Time { return now },
	})

	// Sign up with username.
	recUp := doJSON(t, mgr, http.MethodPost, "/api/auth/sign-up/email", map[string]any{
		"email": "kitze@example.com", "password": "Password123!", "name": "Kitze", "username": "TheKitze",
	}, nil, nil)
	if recUp.Code != http.StatusOK {
		t.Fatalf("signup status=%d body=%s", recUp.Code, recUp.Body.String())
	}

	// Sign in via email.
	recInEmail := doJSON(t, mgr, http.MethodPost, "/api/auth/sign-in/email", map[string]any{
		"email": "KITZE@example.com", "password": "Password123!",
	}, nil, nil)
	if recInEmail.Code != http.StatusOK {
		t.Fatalf("sign-in/email status=%d body=%s", recInEmail.Code, recInEmail.Body.String())
	}

	// Sign in via username (case-insensitive).
	recInUser := doJSON(t, mgr, http.MethodPost, "/api/auth/sign-in/username", map[string]any{
		"username": "thekitze", "password": "Password123!",
	}, nil, nil)
	if recInUser.Code != http.StatusOK {
		t.Fatalf("sign-in/username status=%d body=%s", recInUser.Code, recInUser.Body.String())
	}
	cookies := recInUser.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie on sign-in/username")
	}

	// Check initial get-session expiry (now + 7d).
	recSess1 := doJSON(t, mgr, http.MethodGet, "/api/auth/get-session", nil, cookies, nil)
	var env1 betterauth.SessionEnvelope
	if err := json.Unmarshal(recSess1.Body.Bytes(), &env1); err != nil {
		t.Fatalf("decode env1: %v", err)
	}
	wantInitialExp := now.Add(7 * 24 * time.Hour)
	if !env1.Session.ExpiresAt.Equal(wantInitialExp) {
		t.Fatalf("initial expiresAt=%v want %v", env1.Session.ExpiresAt, wantInitialExp)
	}

	// Advance clock by 25 hours (> 24h updateAge) and call get-session -> slides forward 7 days!
	now = now.Add(25 * time.Hour)
	recSess2 := doJSON(t, mgr, http.MethodGet, "/api/auth/get-session", nil, cookies, nil)
	var env2 betterauth.SessionEnvelope
	if err := json.Unmarshal(recSess2.Body.Bytes(), &env2); err != nil {
		t.Fatalf("decode env2: %v", err)
	}
	wantSlidExp := now.Add(7 * 24 * time.Hour)
	if !env2.Session.ExpiresAt.Equal(wantSlidExp) {
		t.Fatalf("sliding expiresAt=%v want %v", env2.Session.ExpiresAt, wantSlidExp)
	}
	if len(recSess2.Result().Cookies()) == 0 {
		t.Fatal("expected refreshed Set-Cookie header after sliding session update")
	}

	// Sign out revokes session.
	recOut := doJSON(t, mgr, http.MethodPost, "/api/auth/sign-out", nil, cookies, nil)
	if recOut.Code != http.StatusOK {
		t.Fatalf("sign-out status=%d", recOut.Code)
	}
	recAfter := doJSON(t, mgr, http.MethodGet, "/api/auth/get-session", nil, cookies, nil)
	if strings.TrimSpace(recAfter.Body.String()) != "null" {
		t.Fatalf("expected null session after sign-out, got %q", recAfter.Body.String())
	}
}

func TestVerificationCooldownQuotaAtomicRollbackAndVerify(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	failMail := false
	var sent []betterauth.EmailMessage
	mgr := betterauth.NewManager(betterauth.NewMemoryStore(), betterauth.ManagerConfig{
		AppURL:                      "https://app.example.com",
		Secret:                      "test-secret-verify-0123456789",
		RequireEmailVerification:    true,
		AutoSignInAfterVerification: true,
		VerificationCooldown:        60 * time.Second,
		VerificationMaxPerHour:      3,
		Now:                         func() time.Time { return now },
		SendMail: func(_ context.Context, msg betterauth.EmailMessage) error {
			if failMail {
				return errors.New("provider timeout")
			}
			sent = append(sent, msg)
			return nil
		},
	})

	// Initial signup sends email #1.
	recUp := doJSON(t, mgr, http.MethodPost, "/api/auth/sign-up/email", map[string]any{
		"email": "ver@example.com", "password": "Password123!", "name": "Ver",
	}, nil, nil)
	if recUp.Code != http.StatusOK || len(sent) != 1 {
		t.Fatalf("signup status=%d sent=%d", recUp.Code, len(sent))
	}

	// Unverified sign-in must fail with 403 EMAIL_NOT_VERIFIED.
	recSignIn := doJSON(t, mgr, http.MethodPost, "/api/auth/sign-in/email", map[string]any{
		"email": "ver@example.com", "password": "Password123!",
	}, nil, nil)
	if recSignIn.Code != http.StatusForbidden {
		t.Fatalf("unverified sign-in status=%d, want 403", recSignIn.Code)
	}

	// Immediate resend within 60s -> 429 cooldown.
	recCooldown := doJSON(t, mgr, http.MethodPost, "/api/auth/send-verification-email", map[string]any{
		"email": "ver@example.com",
	}, nil, nil)
	if recCooldown.Code != http.StatusTooManyRequests {
		t.Fatalf("cooldown status=%d, want 429", recCooldown.Code)
	}

	// Advance 61s, force mail error -> 500 AND atomic rollback of quota + token!
	now = now.Add(61 * time.Second)
	failMail = true
	recErr := doJSON(t, mgr, http.MethodPost, "/api/auth/send-verification-email", map[string]any{
		"email": "ver@example.com",
	}, nil, nil)
	if recErr.Code != http.StatusInternalServerError {
		t.Fatalf("failed resend status=%d, want 500", recErr.Code)
	}
	if st := mgr.GetVerificationResendStatus("ver@example.com"); st.SendsInLastHour != 1 || !st.CanResend {
		t.Fatalf("quota was not rolled back on mail failure: %+v", st)
	}

	// Mailer recovers -> immediate retry succeeds (send #2), then #3 after 61s, then #4 hits hourly cap!
	failMail = false
	rec2 := doJSON(t, mgr, http.MethodPost, "/api/auth/send-verification-email", map[string]any{"email": "ver@example.com"}, nil, nil)
	if rec2.Code != http.StatusOK {
		t.Fatalf("resend #2 status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	now = now.Add(61 * time.Second)
	rec3 := doJSON(t, mgr, http.MethodPost, "/api/auth/send-verification-email", map[string]any{"email": "ver@example.com"}, nil, nil)
	if rec3.Code != http.StatusOK {
		t.Fatalf("resend #3 status=%d body=%s", rec3.Code, rec3.Body.String())
	}
	now = now.Add(61 * time.Second)
	recCap := doJSON(t, mgr, http.MethodPost, "/api/auth/send-verification-email", map[string]any{"email": "ver@example.com"}, nil, nil)
	if recCap.Code != http.StatusTooManyRequests {
		t.Fatalf("hourly quota cap status=%d, want 429", recCap.Code)
	}

	// Verify email using last token -> auto-signs in and sets session cookie!
	lastTok := sent[len(sent)-1].Token
	recVerify := doJSON(t, mgr, http.MethodGet, "/api/auth/verify-email?token="+url.QueryEscape(lastTok)+"&callbackURL=/welcome", nil, nil, nil)
	if recVerify.Code != http.StatusFound || recVerify.Header().Get("Location") != "/welcome" {
		t.Fatalf("verify-email redirect status=%d loc=%q", recVerify.Code, recVerify.Header().Get("Location"))
	}
	if len(recVerify.Result().Cookies()) == 0 {
		t.Fatal("expected AutoSignInAfterVerification session cookie")
	}

	// Replay same token must fail.
	recReplay := doJSON(t, mgr, http.MethodGet, "/api/auth/verify-email?token="+url.QueryEscape(lastTok), nil, nil, nil)
	if !strings.Contains(recReplay.Header().Get("Location"), "error=invalid_token") {
		t.Fatalf("expected invalid_token on replay, got loc=%q", recReplay.Header().Get("Location"))
	}
}

func TestPasswordResetAbsoluteAppURLAndSessionInvalidation(t *testing.T) {
	t.Parallel()

	var emails []betterauth.EmailMessage
	mgr := betterauth.NewManager(betterauth.NewMemoryStore(), betterauth.ManagerConfig{
		AppURL: "https://portal.kitze.io",
		Secret: "test-secret-reset-0123456789",
		SendMail: func(_ context.Context, msg betterauth.EmailMessage) error {
			emails = append(emails, msg)
			return nil
		},
	})

	recUp := doJSON(t, mgr, http.MethodPost, "/api/auth/sign-up/email", map[string]any{
		"email": "reset@example.com", "password": "OldPassword1!", "name": "Resetter",
	}, nil, nil)
	origCookies := recUp.Result().Cookies()

	// Test relative redirectTo, empty redirectTo, untrusted external redirectTo, and protocol-relative redirectTo.
	for _, redir := range []string{"/reset-password", "", "https://evil.com/phish", "//evil.com/phish"} {
		rec := doJSON(t, mgr, http.MethodPost, "/api/auth/request-password-reset", map[string]any{
			"email": "reset@example.com", "redirectTo": redir,
		}, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("request-password-reset (%q) status=%d", redir, rec.Code)
		}
		last := emails[len(emails)-1]
		if !strings.HasPrefix(last.ActionURL, "https://portal.kitze.io/reset-password?token=") {
			t.Fatalf("reset link for redirectTo=%q must ALWAYS be absolute AppURL, got %q", redir, last.ActionURL)
		}
		if strings.Contains(last.HTML, "evil.com") || strings.Contains(last.Text, "evil.com") {
			t.Fatalf("untrusted host leaked into email for redirectTo=%q", redir)
		}
	}

	// Execute password reset with last token.
	tok := emails[len(emails)-1].Token
	recReset := doJSON(t, mgr, http.MethodPost, "/api/auth/reset-password", map[string]any{
		"token": tok, "newPassword": "NewPassword99!",
	}, origCookies, nil)
	if recReset.Code != http.StatusOK {
		t.Fatalf("reset-password status=%d body=%s", recReset.Code, recReset.Body.String())
	}

	// Token replay must fail.
	recReplay := doJSON(t, mgr, http.MethodPost, "/api/auth/reset-password", map[string]any{
		"token": tok, "newPassword": "AnotherPassword99!",
	}, nil, nil)
	if recReplay.Code != http.StatusBadRequest {
		t.Fatalf("reset token replay status=%d, want 400", recReplay.Code)
	}

	// Original session MUST have been invalidated.
	recOldSess := doJSON(t, mgr, http.MethodGet, "/api/auth/get-session", nil, origCookies, nil)
	if strings.TrimSpace(recOldSess.Body.String()) != "null" {
		t.Fatalf("expected existing session invalidated after password reset, got %s", recOldSess.Body.String())
	}

	// Old password fails, new password succeeds.
	if rec := doJSON(t, mgr, http.MethodPost, "/api/auth/sign-in/email", map[string]any{
		"email": "reset@example.com", "password": "OldPassword1!",
	}, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old password sign-in status=%d, want 401", rec.Code)
	}
	if rec := doJSON(t, mgr, http.MethodPost, "/api/auth/sign-in/email", map[string]any{
		"email": "reset@example.com", "password": "NewPassword99!",
	}, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("new password sign-in status=%d, want 200", rec.Code)
	}
}

func TestChangeEmailChangePasswordUpdateUserAndUsernameAvailability(t *testing.T) {
	t.Parallel()

	var emails []betterauth.EmailMessage
	mgr := betterauth.NewManager(betterauth.NewMemoryStore(), betterauth.ManagerConfig{
		AppURL:            "https://app.example.com",
		Secret:            "test-secret-profile-0123456789",
		EnableChangeEmail: true,
		SendMail: func(_ context.Context, msg betterauth.EmailMessage) error {
			emails = append(emails, msg)
			return nil
		},
	})

	// Username available before signup.
	recAvail := doJSON(t, mgr, http.MethodGet, "/api/auth/is-username-available?username=maker1", nil, nil, nil)
	if !strings.Contains(recAvail.Body.String(), `"available":true`) {
		t.Fatalf("expected available:true, got %s", recAvail.Body.String())
	}

	recUp := doJSON(t, mgr, http.MethodPost, "/api/auth/sign-up/email", map[string]any{
		"email": "maker@example.com", "password": "Password123!", "name": "Maker", "username": "maker1",
	}, nil, nil)
	cookies1 := recUp.Result().Cookies()

	// Create a second session for revokeOtherSessions check.
	recIn2 := doJSON(t, mgr, http.MethodPost, "/api/auth/sign-in/email", map[string]any{
		"email": "maker@example.com", "password": "Password123!",
	}, nil, nil)
	cookies2 := recIn2.Result().Cookies()

	// Username now taken.
	recTaken := doJSON(t, mgr, http.MethodPost, "/api/auth/is-username-available", map[string]any{"username": "MAKER1"}, nil, nil)
	if !strings.Contains(recTaken.Body.String(), `"available":false`) {
		t.Fatalf("expected available:false, got %s", recTaken.Body.String())
	}

	// Update user name + username + image.
	recUpd := doJSON(t, mgr, http.MethodPost, "/api/auth/update-user", map[string]any{
		"name":     "Super Maker",
		"username": "supermaker",
		"image":    "https://cdn.example.com/avatar.png",
	}, cookies1, nil)
	if recUpd.Code != http.StatusOK || !strings.Contains(recUpd.Body.String(), `"Super Maker"`) {
		t.Fatalf("update-user status=%d body=%s", recUpd.Code, recUpd.Body.String())
	}

	// Change password revoking other sessions.
	recChPw := doJSON(t, mgr, http.MethodPost, "/api/auth/change-password", map[string]any{
		"currentPassword":     "Password123!",
		"newPassword":         "BetterPass456!",
		"revokeOtherSessions": true,
	}, cookies1, nil)
	if recChPw.Code != http.StatusOK {
		t.Fatalf("change-password status=%d body=%s", recChPw.Code, recChPw.Body.String())
	}
	if rec := doJSON(t, mgr, http.MethodGet, "/api/auth/get-session", nil, cookies2, nil); strings.TrimSpace(rec.Body.String()) != "null" {
		t.Fatalf("expected second session revoked, got %s", rec.Body.String())
	}

	// Change email + verify link.
	recChEm := doJSON(t, mgr, http.MethodPost, "/api/auth/change-email", map[string]any{
		"newEmail":    "newmaker@example.com",
		"callbackURL": "/settings",
	}, cookies1, nil)
	if recChEm.Code != http.StatusOK || len(emails) != 1 {
		t.Fatalf("change-email status=%d emails=%d body=%s", recChEm.Code, len(emails), recChEm.Body.String())
	}
	if !strings.HasPrefix(emails[0].ActionURL, "https://app.example.com/api/auth/verify-change-email?") {
		t.Fatalf("expected absolute change-email link, got %q", emails[0].ActionURL)
	}
	u, _ := url.Parse(emails[0].ActionURL)
	recConfirm := doJSON(t, mgr, http.MethodGet, u.RequestURI(), nil, nil, nil)
	if recConfirm.Code != http.StatusFound || recConfirm.Header().Get("Location") != "/settings" {
		t.Fatalf("verify-change-email status=%d loc=%q", recConfirm.Code, recConfirm.Header().Get("Location"))
	}
	recSess := doJSON(t, mgr, http.MethodGet, "/api/auth/get-session", nil, cookies1, nil)
	if !strings.Contains(recSess.Body.String(), `"newmaker@example.com"`) {
		t.Fatalf("expected updated email in session, got %s", recSess.Body.String())
	}
}

func TestOAuthStateLinkingAndScopePreserver(t *testing.T) {
	t.Parallel()

	store := betterauth.NewMemoryStore()
	incomingScope := "user:email,read:user,repo"
	incomingToken := "gho_full_repo_token"
	preservedCalls := 0

	mgr := betterauth.NewManager(store, betterauth.ManagerConfig{
		AppURL: "https://app.example.com",
		Secret: "test-secret-oauth-0123456789",
		OAuthProviders: map[string]betterauth.OAuthProviderConfig{
			"github": {
				ClientID:     "gh_client",
				ClientSecret: "gh_secret",
				Scopes:       []string{"read:user", "user:email", "repo"},
				ExchangeFunc: func(_ context.Context, code, _ string) (betterauth.OAuthProfile, error) {
					return betterauth.OAuthProfile{
						AccountID:     "4242",
						Email:         "seller@example.com",
						EmailVerified: true,
						Name:          "Seller",
						Username:      "sellergh",
						AccessToken:   incomingToken,
						Scope:         incomingScope,
					}, nil
				},
			},
			"google": {
				ClientID:     "google_client",
				ClientSecret: "google_secret",
				ExchangeFunc: func(_ context.Context, code, _ string) (betterauth.OAuthProfile, error) {
					return betterauth.OAuthProfile{
						AccountID:     "g_999",
						Email:         "seller@example.com",
						EmailVerified: true,
						Name:          "Seller Google",
						AccessToken:   "goog_tok",
						Scope:         "openid email profile",
					}, nil
				},
			},
		},
		OAuthScopePreserver: func(_ context.Context, in betterauth.OAuthTokenLinkInput) (betterauth.OAuthTokenLinkDecision, error) {
			preservedCalls++
			if in.Existing != nil && in.Existing.Scope != nil && strings.Contains(*in.Existing.Scope, "repo") && !strings.Contains(in.IncomingScope, "repo") {
				return betterauth.OAuthTokenLinkDecision{
					AccessToken: *in.Existing.AccessToken,
					Scope:       *in.Existing.Scope,
					Preserved:   true,
				}, nil
			}
			return betterauth.OAuthTokenLinkDecision{
				AccessToken: in.IncomingToken,
				Scope:       in.IncomingScope,
			}, nil
		},
	})

	startAndCallback := func(endpoint, provider string, sessCookies []*http.Cookie) *httptest.ResponseRecorder {
		recStart := doJSON(t, mgr, http.MethodPost, endpoint, map[string]any{
			"provider": provider, "callbackURL": "/dashboard",
		}, sessCookies, nil)
		if recStart.Code != http.StatusOK {
			t.Fatalf("oauth start %s status=%d body=%s", endpoint, recStart.Code, recStart.Body.String())
		}
		var startResp struct {
			URL string `json:"url"`
		}
		_ = json.Unmarshal(recStart.Body.Bytes(), &startResp)
		parsed, _ := url.Parse(startResp.URL)
		state := parsed.Query().Get("state")
		if state == "" {
			t.Fatalf("missing oauth state in %q", startResp.URL)
		}
		allCookies := append(append([]*http.Cookie{}, sessCookies...), recStart.Result().Cookies()...)
		return doJSON(t, mgr, http.MethodGet, "/api/auth/callback/"+provider+"?code=abc&state="+url.QueryEscape(state), nil, allCookies, nil)
	}

	// 1. First GitHub OAuth sign-in stores full repo-scoped token.
	recCB1 := startAndCallback("/api/auth/sign-in/social", "github", nil)
	if recCB1.Code != http.StatusFound || recCB1.Header().Get("Location") != "/dashboard" {
		t.Fatalf("first github callback status=%d loc=%q", recCB1.Code, recCB1.Header().Get("Location"))
	}
	userCookies := recCB1.Result().Cookies()

	// 2. Second GitHub sign-in with narrower scope MUST preserve original repo token via OAuthScopePreserver!
	incomingToken = "gho_narrow_token"
	incomingScope = "read:user"
	recCB2 := startAndCallback("/api/auth/sign-in/social", "github", nil)
	if recCB2.Code != http.StatusFound {
		t.Fatalf("second github callback status=%d", recCB2.Code)
	}
	if preservedCalls != 1 {
		t.Fatalf("OAuthScopePreserver calls = %d, want 1", preservedCalls)
	}
	acc, err := store.GetOAuthAccount(context.Background(), "github", "4242")
	if err != nil || acc.AccessToken == nil || *acc.AccessToken != "gho_full_repo_token" {
		t.Fatalf("expected repo token preserved, got acc=%+v err=%v", acc, err)
	}

	// 3. Link Google to signed-in user via /link-social.
	recLink := startAndCallback("/api/auth/link-social", "google", userCookies)
	if recLink.Code != http.StatusFound || recLink.Header().Get("Location") != "/dashboard" {
		t.Fatalf("google link callback status=%d loc=%q", recLink.Code, recLink.Header().Get("Location"))
	}
	recList := doJSON(t, mgr, http.MethodGet, "/api/auth/list-accounts", nil, userCookies, nil)
	if !strings.Contains(recList.Body.String(), `"github"`) || !strings.Contains(recList.Body.String(), `"google"`) {
		t.Fatalf("expected both github & google accounts linked, got %s", recList.Body.String())
	}
}

func TestAPIKeyRFAndZTSVerificationAndRateLimit(t *testing.T) {
	t.Parallel()

	mgr := betterauth.NewManager(betterauth.NewMemoryStore(), betterauth.ManagerConfig{
		AppURL: "https://app.example.com",
		Secret: "test-secret-apikey-0123456789",
	})

	recUp := doJSON(t, mgr, http.MethodPost, "/api/auth/sign-up/email", map[string]any{
		"email": "cli@example.com", "password": "Password123!", "name": "CLI User",
	}, nil, nil)
	cookies := recUp.Result().Cookies()

	// Create rf_ key with rateLimitMax=2 and zts_ key.
	recRF := doJSON(t, mgr, http.MethodPost, "/api/auth/api-key/create", map[string]any{
		"name":                "ReleaseFlow CLI",
		"prefix":              "rf_",
		"rateLimitEnabled":    true,
		"rateLimitMax":        2,
		"rateLimitTimeWindow": 60000,
	}, cookies, nil)
	var rfKey struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}
	_ = json.Unmarshal(recRF.Body.Bytes(), &rfKey)
	if !strings.HasPrefix(rfKey.Key, "rf_") {
		t.Fatalf("expected rf_ prefix, got %q", rfKey.Key)
	}

	recZTS := doJSON(t, mgr, http.MethodPost, "/api/auth/api-key/create", map[string]any{
		"name":   "ZTS CLI",
		"prefix": "zts_",
	}, cookies, nil)
	var ztsKey struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}
	_ = json.Unmarshal(recZTS.Body.Bytes(), &ztsKey)
	if !strings.HasPrefix(ztsKey.Key, "zts_") {
		t.Fatalf("expected zts_ prefix, got %q", ztsKey.Key)
	}

	// Authenticate /get-session via x-api-key (rf_) and Authorization: Bearer (zts_).
	recAuth1 := doJSON(t, mgr, http.MethodGet, "/api/auth/get-session", nil, nil, map[string]string{"x-api-key": rfKey.Key})
	if recAuth1.Code != http.StatusOK || !strings.Contains(recAuth1.Body.String(), `"cli@example.com"`) {
		t.Fatalf("rf_ x-api-key get-session status=%d body=%s", recAuth1.Code, recAuth1.Body.String())
	}
	recAuth2 := doJSON(t, mgr, http.MethodGet, "/api/auth/get-session", nil, nil, map[string]string{"Authorization": "Bearer " + ztsKey.Key})
	if recAuth2.Code != http.StatusOK || !strings.Contains(recAuth2.Body.String(), `"cli@example.com"`) {
		t.Fatalf("zts_ Bearer get-session status=%d body=%s", recAuth2.Code, recAuth2.Body.String())
	}

	// 2nd use of rf_ key via /api-key/verify succeeds; 3rd use triggers RATE_LIMITED.
	recVer2 := doJSON(t, mgr, http.MethodPost, "/api/auth/api-key/verify", map[string]any{"key": rfKey.Key}, nil, nil)
	if !strings.Contains(recVer2.Body.String(), `"valid":true`) {
		t.Fatalf("2nd rf_ verify expected valid:true, got %s", recVer2.Body.String())
	}
	recVer3 := doJSON(t, mgr, http.MethodPost, "/api/auth/api-key/verify", map[string]any{"key": rfKey.Key}, nil, nil)
	if !strings.Contains(recVer3.Body.String(), `"RATE_LIMITED"`) {
		t.Fatalf("3rd rf_ verify expected RATE_LIMITED, got %s", recVer3.Body.String())
	}

	// Disable zts_ key -> verify fails.
	disabled := false
	doJSON(t, mgr, http.MethodPost, "/api/auth/api-key/update", map[string]any{"keyId": ztsKey.ID, "enabled": disabled}, cookies, nil)
	recDisabled := doJSON(t, mgr, http.MethodPost, "/api/auth/api-key/verify", map[string]any{"key": ztsKey.Key}, nil, nil)
	if !strings.Contains(recDisabled.Body.String(), `"valid":false`) {
		t.Fatalf("disabled key should fail verification, got %s", recDisabled.Body.String())
	}
}

func TestAdminPluginListImpersonateBanUnbanAndSetRole(t *testing.T) {
	t.Parallel()

	store := betterauth.NewMemoryStore()
	mgr := betterauth.NewManager(store, betterauth.ManagerConfig{
		AppURL: "https://app.example.com",
		Secret: "test-secret-admin-0123456789",
	})

	// Create admin and normal user.
	recAdminUp := doJSON(t, mgr, http.MethodPost, "/api/auth/sign-up/email", map[string]any{
		"email": "admin@example.com", "password": "Password123!", "name": "Admin",
	}, nil, nil)
	adminCookies := recAdminUp.Result().Cookies()
	adminUser, _ := store.GetUserByEmail(context.Background(), "admin@example.com")
	adminRole := "admin"
	_, _ = store.UpdateUser(context.Background(), adminUser.ID, betterauth.UpdateUserInput{Role: &adminRole})

	recUserUp := doJSON(t, mgr, http.MethodPost, "/api/auth/sign-up/email", map[string]any{
		"email": "member@example.com", "password": "Password123!", "name": "Member",
	}, nil, nil)
	userCookies := recUserUp.Result().Cookies()
	memberUser, _ := store.GetUserByEmail(context.Background(), "member@example.com")

	// Normal user forbidden from admin routes.
	if rec := doJSON(t, mgr, http.MethodGet, "/api/auth/admin/list-users", nil, userCookies, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin list-users status=%d, want 403", rec.Code)
	}

	// Admin list-users with search.
	recList := doJSON(t, mgr, http.MethodGet, "/api/auth/admin/list-users?searchValue=member&sortBy=email&sortDirection=asc", nil, adminCookies, nil)
	if recList.Code != http.StatusOK || !strings.Contains(recList.Body.String(), `"total":1`) {
		t.Fatalf("admin list-users status=%d body=%s", recList.Code, recList.Body.String())
	}

	// Admin impersonates member, then stops impersonating -> restores admin session!
	recImp := doJSON(t, mgr, http.MethodPost, "/api/auth/admin/impersonate-user", map[string]any{"userId": memberUser.ID}, adminCookies, nil)
	if recImp.Code != http.StatusOK {
		t.Fatalf("impersonate status=%d body=%s", recImp.Code, recImp.Body.String())
	}
	impCookies := recImp.Result().Cookies()
	recWhoImp := doJSON(t, mgr, http.MethodGet, "/api/auth/get-session", nil, impCookies, nil)
	var impEnv betterauth.SessionEnvelope
	_ = json.Unmarshal(recWhoImp.Body.Bytes(), &impEnv)
	if impEnv.User.ID != memberUser.ID || impEnv.Session.ImpersonatedBy == nil || *impEnv.Session.ImpersonatedBy != adminUser.ID {
		t.Fatalf("unexpected impersonation session: %+v", impEnv)
	}

	recStop := doJSON(t, mgr, http.MethodPost, "/api/auth/admin/stop-impersonating", nil, impCookies, nil)
	if recStop.Code != http.StatusOK {
		t.Fatalf("stop-impersonating status=%d body=%s", recStop.Code, recStop.Body.String())
	}
	restoredCookies := recStop.Result().Cookies()
	recWhoAdmin := doJSON(t, mgr, http.MethodGet, "/api/auth/get-session", nil, restoredCookies, nil)
	if !strings.Contains(recWhoAdmin.Body.String(), `"admin@example.com"`) {
		t.Fatalf("expected restored admin session, got %s", recWhoAdmin.Body.String())
	}

	// Set role.
	recRole := doJSON(t, mgr, http.MethodPost, "/api/auth/admin/set-role", map[string]any{
		"userId": memberUser.ID, "role": "superadmin",
	}, restoredCookies, nil)
	if recRole.Code != http.StatusOK || !strings.Contains(recRole.Body.String(), `"superadmin"`) {
		t.Fatalf("set-role status=%d body=%s", recRole.Code, recRole.Body.String())
	}

	// Ban user (revokes active sessions & blocks sign-in), then unban user.
	recBan := doJSON(t, mgr, http.MethodPost, "/api/auth/admin/ban-user", map[string]any{
		"userId": memberUser.ID, "banReason": "spam",
	}, restoredCookies, nil)
	if recBan.Code != http.StatusOK {
		t.Fatalf("ban-user status=%d body=%s", recBan.Code, recBan.Body.String())
	}
	if rec := doJSON(t, mgr, http.MethodGet, "/api/auth/get-session", nil, userCookies, nil); strings.TrimSpace(rec.Body.String()) != "null" {
		t.Fatalf("expected banned user's session revoked, got %s", rec.Body.String())
	}
	if rec := doJSON(t, mgr, http.MethodPost, "/api/auth/sign-in/email", map[string]any{
		"email": "member@example.com", "password": "Password123!",
	}, nil, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("banned user sign-in status=%d, want 403", rec.Code)
	}

	recUnban := doJSON(t, mgr, http.MethodPost, "/api/auth/admin/unban-user", map[string]any{
		"userId": memberUser.ID,
	}, restoredCookies, nil)
	if recUnban.Code != http.StatusOK {
		t.Fatalf("unban-user status=%d body=%s", recUnban.Code, recUnban.Body.String())
	}
	if rec := doJSON(t, mgr, http.MethodPost, "/api/auth/sign-in/email", map[string]any{
		"email": "member@example.com", "password": "Password123!",
	}, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("unbanned user sign-in status=%d, want 200", rec.Code)
	}
}

func TestManagerMountInLaravelRouter(t *testing.T) {
	t.Parallel()

	mgr := betterauth.NewManager(betterauth.NewMemoryStore(), betterauth.ManagerConfig{
		AppURL: "http://localhost",
		Secret: "mount-test-secret-0123456789abcdef",
	})
	env := config.NewEnv(map[string]string{
		"APP_ENV":        "testing",
		"APP_KEY":        "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER": "memory",
		"CACHE_STORE":    "memory",
	})
	app, err := laravel.New(laravel.Options{
		Env:    env,
		Config: config.FromEnv(env),
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				mgr.Mount(route)
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	// Sign up through mounted Laravel router and verify Set-Cookie is NOT double-encoded.
	body := bytes.NewBufferString(`{"email":"mounted@example.com","password":"Password123!","name":"Mounted"}`)
	reqUp := httptest.NewRequest(http.MethodPost, "http://localhost/api/auth/sign-up/email", body)
	reqUp.Header.Set("Content-Type", "application/json")
	recUp := httptest.NewRecorder()
	app.ServeHTTP(recUp, reqUp)
	if recUp.Code != http.StatusOK {
		t.Fatalf("mounted sign-up status=%d body=%s", recUp.Code, recUp.Body.String())
	}
	if strings.Contains(recUp.Header().Get("Set-Cookie"), "%253D") {
		t.Fatalf("mounted Manager double-encoded cookie: %q", recUp.Header().Get("Set-Cookie"))
	}

	reqSess := httptest.NewRequest(http.MethodGet, "http://localhost/api/auth/get-session", nil)
	for _, c := range recUp.Result().Cookies() {
		reqSess.AddCookie(c)
	}
	recSess := httptest.NewRecorder()
	app.ServeHTTP(recSess, reqSess)
	if recSess.Code != http.StatusOK || !strings.Contains(recSess.Body.String(), `"mounted@example.com"`) {
		t.Fatalf("mounted get-session status=%d body=%s", recSess.Code, recSess.Body.String())
	}
}

type noopSQLDriver struct {
	mu      sync.Mutex
	queries []string
}

func (d *noopSQLDriver) Open(string) (driver.Conn, error) { return &noopSQLConn{d: d}, nil }

type noopSQLConn struct{ d *noopSQLDriver }

func (c *noopSQLConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not implemented") }
func (c *noopSQLConn) Close() error                        { return nil }
func (c *noopSQLConn) Begin() (driver.Tx, error)           { return nil, errors.New("not implemented") }
func (c *noopSQLConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.d.mu.Lock()
	c.d.queries = append(c.d.queries, query)
	c.d.mu.Unlock()
	return driver.RowsAffected(1), nil
}

func TestPostgresStoreValidationAndSchemaOptions(t *testing.T) {
	t.Parallel()

	if _, err := betterauth.NewPostgresStore(nil); err == nil {
		t.Fatal("expected error for nil *sql.DB")
	}

	drv := &noopSQLDriver{}
	sql.Register("betterauth_test_pg_stub", drv)
	db, err := sql.Open("betterauth_test_pg_stub", "")
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer db.Close()

	// Unsafe SQL identifier rejected.
	if _, err := betterauth.NewPostgresStore(db, betterauth.WithPostgresSchema(betterauth.PostgresSchema{
		Users: `users"; DROP TABLE users; --`,
	})); err == nil {
		t.Fatal("expected error for unsafe postgres table identifier")
	}

	// Default singular schema & plural schema execute cleanly with quoted identifiers.
	pgPlural, err := betterauth.NewPostgresStore(db, betterauth.WithPostgresSchema(betterauth.PluralPostgresSchema()))
	if err != nil {
		t.Fatalf("NewPostgresStore plural: %v", err)
	}
	if pgPlural.Schema().Users != "users" || pgPlural.Schema().Accounts != "accounts" || pgPlural.Schema().Verifications != "verifications" {
		t.Fatalf("unexpected plural schema: %+v", pgPlural.Schema())
	}
	if err := pgPlural.DeleteUserAccounts(context.Background(), "u1"); err != nil {
		t.Fatalf("DeleteUserAccounts: %v", err)
	}
	if err := pgPlural.DeleteUser(context.Background(), "u1"); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if len(drv.queries) != 2 || !strings.Contains(drv.queries[0], `"accounts"`) || !strings.Contains(drv.queries[1], `"users"`) {
		t.Fatalf("unexpected postgres SQL queries: %v", drv.queries)
	}
}

type recordedSQLCall struct {
	query string
	args  []driver.NamedValue
}

type stubPGDriver struct {
	mu      sync.Mutex
	calls   []recordedSQLCall
	execErr error
}

func (d *stubPGDriver) Open(string) (driver.Conn, error) { return &stubPGConn{d: d}, nil }

type stubPGConn struct{ d *stubPGDriver }

func (c *stubPGConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not implemented") }
func (c *stubPGConn) Close() error                        { return nil }
func (c *stubPGConn) Begin() (driver.Tx, error)           { return nil, errors.New("not implemented") }

func (c *stubPGConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.d.mu.Lock()
	c.d.calls = append(c.d.calls, recordedSQLCall{query: query, args: append([]driver.NamedValue(nil), args...)})
	err := c.d.execErr
	c.d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return driver.RowsAffected(1), nil
}

func (c *stubPGConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.d.mu.Lock()
	c.d.calls = append(c.d.calls, recordedSQLCall{query: query, args: append([]driver.NamedValue(nil), args...)})
	c.d.mu.Unlock()
	if strings.Contains(query, "SELECT COUNT(*)") {
		return &singleCountRows{count: 0}, nil
	}
	return &emptyRows{}, nil
}

type singleCountRows struct {
	count int64
	done  bool
}

func (r *singleCountRows) Columns() []string { return []string{"count"} }
func (r *singleCountRows) Close() error      { return nil }
func (r *singleCountRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.count
	return nil
}

type emptyRows struct{}

func (r *emptyRows) Columns() []string           { return []string{"id"} }
func (r *emptyRows) Close() error                { return nil }
func (r *emptyRows) Next([]driver.Value) error   { return io.EOF }

func TestStoreUsernameNormalizationILIKEEscapeUniqueViolationAndConstantTimeSession(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)

	// 1. MemoryStore normalizes Username on CreateUser and uses constant-time session lookup.
	mem := betterauth.NewMemoryStore()
	rawUname := "  Alice_Dev  "
	if err := mem.CreateUser(ctx, &betterauth.User{
		ID:        "u1",
		Name:      "Alice",
		Email:     "  Alice@Example.com ",
		Username:  &rawUname,
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	gotUser, err := mem.GetUserByUsername(ctx, "ALICE_DEV")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	if gotUser.Username == nil || *gotUser.Username != "alice_dev" {
		t.Fatalf("expected normalized username %q, got %v", "alice_dev", gotUser.Username)
	}
	dupUname := "ALICE_DEV"
	if err := mem.CreateUser(ctx, &betterauth.User{
		ID:        "u2",
		Name:      "Alice 2",
		Email:     "alice2@example.com",
		Username:  &dupUname,
		CreatedAt: now,
		UpdatedAt: now,
	}); !errors.Is(err, betterauth.ErrConflict) {
		t.Fatalf("duplicate normalized username = %v, want ErrConflict", err)
	}

	if err := mem.CreateSession(ctx, &betterauth.Session{
		ID:        "s1",
		Token:     "tok_secret_value_1234567890",
		UserID:    "u1",
		ExpiresAt: now.Add(time.Hour),
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if sess, err := mem.GetSessionByToken(ctx, "tok_secret_value_1234567890"); err != nil || sess.ID != "s1" {
		t.Fatalf("GetSessionByToken valid: sess=%+v err=%v", sess, err)
	}
	if _, err := mem.GetSessionByToken(ctx, "tok_secret_value_1234567899"); !errors.Is(err, betterauth.ErrNotFound) {
		t.Fatalf("GetSessionByToken wrong = %v, want ErrNotFound", err)
	}

	// 2. PostgresStore normalizes Username, escapes ILIKE wildcards with ESCAPE '\', and checks pgconn.PgError 23505.
	drv := &stubPGDriver{}
	sql.Register("betterauth_test_pg_hardening", drv)
	db, err := sql.Open("betterauth_test_pg_hardening", "")
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer db.Close()

	pg, err := betterauth.NewPostgresStore(db)
	if err != nil {
		t.Fatalf("NewPostgresStore: %v", err)
	}

	spacedUname := "  Bob_Admin  "
	if err := pg.CreateUser(ctx, &betterauth.User{
		ID:        "u_pg_1",
		Name:      "Bob",
		Email:     "Bob@Example.com",
		Username:  &spacedUname,
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("pg.CreateUser: %v", err)
	}
	if len(drv.calls) != 1 {
		t.Fatalf("expected 1 CreateUser SQL call, got %d", len(drv.calls))
	}
	if got := drv.calls[0].args[5].Value; got != "bob_admin" {
		t.Fatalf("PostgresStore.CreateUser username arg = %#v, want %q", got, "bob_admin")
	}

	// ListUsers escapes %, _, and \ and includes ESCAPE '\' in SQL.
	if _, err := pg.ListUsers(ctx, betterauth.ListUsersParams{SearchValue: `100%_a\b`}); err != nil {
		t.Fatalf("pg.ListUsers: %v", err)
	}
	if len(drv.calls) != 3 {
		t.Fatalf("expected 3 SQL calls total, got %d", len(drv.calls))
	}
	for _, idx := range []int{1, 2} {
		call := drv.calls[idx]
		if !strings.Contains(call.query, `ESCAPE '\'`) {
			t.Fatalf("ListUsers query[%d] missing ESCAPE '\\': %s", idx, call.query)
		}
		if want := `%100\%\_a\\b%`; call.args[0].Value != want {
			t.Fatalf("ListUsers query[%d] like arg = %q, want %q", idx, call.args[0].Value, want)
		}
	}

	// pgconn.PgError code 23505 -> ErrConflict.
	drv.execErr = &pgconn.PgError{Code: "23505", Message: "duplicate key value"}
	if err := pg.CreateUser(ctx, &betterauth.User{ID: "u_dup", Email: "dup@example.com", CreatedAt: now, UpdatedAt: now}); !errors.Is(err, betterauth.ErrConflict) {
		t.Fatalf("PgError 23505 = %v, want ErrConflict", err)
	}

	// Non-23505 pgconn.PgError must NOT falsely match ErrConflict even if message contains "23505".
	otherPG := &pgconn.PgError{Code: "22001", Message: "value 23505 too long"}
	drv.execErr = otherPG
	err = pg.CreateUser(ctx, &betterauth.User{ID: "u_other", Email: "o@example.com", CreatedAt: now, UpdatedAt: now})
	if errors.Is(err, betterauth.ErrConflict) || !errors.Is(err, otherPG) {
		t.Fatalf("non-23505 PgError should not map to ErrConflict, got %v", err)
	}

	// Fallback generic driver error string still maps to ErrConflict.
	drv.execErr = errors.New("pq: duplicate key value violates unique constraint")
	if err := pg.CreateUser(ctx, &betterauth.User{ID: "u_fb", Email: "fb@example.com", CreatedAt: now, UpdatedAt: now}); !errors.Is(err, betterauth.ErrConflict) {
		t.Fatalf("fallback unique constraint error = %v, want ErrConflict", err)
	}
}
