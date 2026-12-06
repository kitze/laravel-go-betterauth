package betterauth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"golang.org/x/crypto/bcrypt"

	"github.com/kitze/laravel-go-betterauth"
)

func TestScryptRoundTripAndNFKC(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	salt := "0123456789abcdef0123456789abcdef"
	// "café" in NFC vs NFD (decomposed 'e' + U+0301) must normalize identically under NFKC.
	nfc := "caf\u00e9-P@ssw0rd!"
	nfd := "cafe\u0301-P@ssw0rd!"

	hash, err := betterauth.HashScrypt(nfc, salt)
	if err != nil {
		t.Fatalf("HashScrypt: %v", err)
	}
	if !betterauth.IsBetterAuthScryptHash(hash) {
		t.Fatalf("expected valid Better Auth scrypt format, got %q", hash)
	}

	ok, err := betterauth.VerifyScrypt(ctx, nfd, hash)
	if err != nil || !ok {
		t.Fatalf("VerifyScrypt NFD vs NFC = (%v, %v), want (true, nil)", ok, err)
	}

	ok, err = betterauth.VerifyScrypt(ctx, "wrong-password", hash)
	if err != nil || ok {
		t.Fatalf("VerifyScrypt wrong password = (%v, %v), want (false, nil)", ok, err)
	}

	// VerifyPassword should match scrypt AND emit a lazy bcrypt upgrade hash!
	match, err := betterauth.VerifyPassword(ctx, nfd, hash, bcrypt.MinCost)
	if err != nil {
		t.Fatalf("VerifyPassword: %v", err)
	}
	if !match.Matched || !match.NeedsRehash || !betterauth.IsBcryptHash(match.UpgradedHash) {
		t.Fatalf("expected lazy bcrypt upgrade, got %+v", match)
	}

	// Subsequent login against the upgraded bcrypt hash succeeds without rehash.
	match2, err := betterauth.VerifyPassword(ctx, nfc, match.UpgradedHash, bcrypt.MinCost)
	if err != nil || !match2.Matched || match2.NeedsRehash {
		t.Fatalf("VerifyPassword upgraded bcrypt = (%+v, %v), want Matched=true NeedsRehash=false", match2, err)
	}
}

func TestCrossCompatibilityWithRealBetterAuthNode(t *testing.T) {
	t.Parallel()

	nodePath, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}

	// Run exact Node crypto matching @better-auth/utils/password.node.mjs and better-call/dist/crypto.cjs
	script := `
const crypto = require("node:crypto");
const pw = "Tinkerer\u00e9!2026#";
const salt = "aabbccddeeff00112233445566778899";
const dk = crypto.scryptSync(pw.normalize("NFKC"), salt, 64, { N: 16384, r: 16, p: 1, maxmem: 128 * 16384 * 16 * 2 });
const scryptHash = salt + ":" + dk.toString("hex");
const secret = "super-secret-better-auth-key-32bytes!";
const token = "sess_abc123XYZ_token_value";
const sig = crypto.createHmac("sha256", secret).update(token).digest("base64");
const signedCookie = encodeURIComponent(token + "." + sig);
const apiKeyRaw = "tnk_live_abc123456789";
const apiKeyHash = crypto.createHash("sha256").update(apiKeyRaw).digest("base64url");
process.stdout.write(JSON.stringify({ scryptHash, sig, signedCookie, apiKeyHash }));
`
	out, err := exec.Command(nodePath, "-e", script).Output()
	if err != nil {
		t.Fatalf("node vector generation failed: %v", err)
	}

	// Quick parse without importing extra helpers.
	raw := string(out)
	extract := func(key string) string {
		marker := `"` + key + `":"`
		i := strings.Index(raw, marker)
		if i < 0 {
			t.Fatalf("missing key %s in %s", key, raw)
		}
		rest := raw[i+len(marker):]
		j := strings.IndexByte(rest, '"')
		return rest[:j]
	}

	nodeScrypt := extract("scryptHash")
	nodeSig := extract("sig")
	nodeSignedCookie := extract("signedCookie")
	nodeAPIKeyHash := extract("apiKeyHash")

	goScrypt, err := betterauth.HashScrypt("Tinkerer\u00e9!2026#", "aabbccddeeff00112233445566778899")
	if err != nil {
		t.Fatalf("HashScrypt: %v", err)
	}
	if goScrypt != nodeScrypt {
		t.Fatalf("scrypt mismatch:\ngo:   %s\nnode: %s", goScrypt, nodeScrypt)
	}

	ok, err := betterauth.VerifyScrypt(context.Background(), "Tinkere\u0072e\u0301!2026#", nodeScrypt)
	if err != nil || !ok {
		t.Fatalf("VerifyScrypt against Node hash failed: ok=%v err=%v", ok, err)
	}

	secret := "super-secret-better-auth-key-32bytes!"
	token := "sess_abc123XYZ_token_value"

	if got := betterauth.MakeSignature(token, secret); got != nodeSig {
		t.Fatalf("cookie sig mismatch:\ngo:   %s\nnode: %s", got, nodeSig)
	}
	if got := betterauth.SignCookieValue(token, secret); got != nodeSignedCookie {
		t.Fatalf("signed cookie value mismatch:\ngo:   %s\nnode: %s", got, nodeSignedCookie)
	}
	verified, valid := betterauth.VerifyCookieValue(nodeSignedCookie, secret)
	if !valid || verified != token {
		t.Fatalf("VerifyCookieValue(nodeSignedCookie) = (%q, %v), want (%q, true)", verified, valid, token)
	}

	if got := betterauth.HashAPIKey("tnk_live_abc123456789"); got != nodeAPIKeyHash {
		t.Fatalf("API key hash mismatch:\ngo:   %s\nnode: %s", got, nodeAPIKeyHash)
	}
	if !betterauth.VerifyAPIKey("tnk_live_abc123456789", nodeAPIKeyHash) {
		t.Fatal("VerifyAPIKey failed against Node hash")
	}
}

func TestSignedCookiesSecureAndPlain(t *testing.T) {
	t.Parallel()

	secret := "test-better-auth-secret-value"
	token := "tok_998877665544332211"

	// Secure cookie (__Secure-tinkerer-club.session_token)
	secCookie := betterauth.NewSessionCookie("tinkerer-club", token, secret, betterauth.CookieOptions{
		Secure: true,
		MaxAge: 30 * 24 * time.Hour,
	})
	if secCookie.Name != "__Secure-tinkerer-club.session_token" || !secCookie.Secure || !secCookie.HttpOnly {
		t.Fatalf("unexpected secure cookie: %+v", secCookie)
	}

	req := httptest.NewRequest(http.MethodGet, "https://app.tinkerer.club/", nil)
	req.AddCookie(secCookie)
	gotToken, gotName, ok := betterauth.ExtractSessionToken(req, "tinkerer-club", secret)
	if !ok || gotToken != token || gotName != "__Secure-tinkerer-club.session_token" {
		t.Fatalf("ExtractSessionToken secure = (%q, %q, %v)", gotToken, gotName, ok)
	}

	// Plain cookie fallback (tinkerer-club.session_token)
	plainCookie := betterauth.NewSessionCookie("tinkerer-club", token, secret, betterauth.CookieOptions{
		Secure: false,
	})
	if plainCookie.Name != "tinkerer-club.session_token" {
		t.Fatalf("unexpected plain cookie name: %q", plainCookie.Name)
	}
	req2 := httptest.NewRequest(http.MethodGet, "http://localhost:3000/", nil)
	req2.AddCookie(plainCookie)
	gotToken, gotName, ok = betterauth.ExtractSessionToken(req2, "tinkerer-club", secret)
	if !ok || gotToken != token || gotName != "tinkerer-club.session_token" {
		t.Fatalf("ExtractSessionToken plain = (%q, %q, %v)", gotToken, gotName, ok)
	}

	// Tampered signature must fail.
	req3 := httptest.NewRequest(http.MethodGet, "http://localhost:3000/", nil)
	req3.AddCookie(&http.Cookie{Name: "tinkerer-club.session_token", Value: plainCookie.Value + "A"})
	if _, _, ok := betterauth.ExtractSessionToken(req3, "tinkerer-club", secret); ok {
		t.Fatal("expected tampered cookie to fail verification")
	}

	// Wrong secret must fail.
	if _, _, ok := betterauth.ExtractSessionToken(req2, "tinkerer-club", "wrong-secret"); ok {
		t.Fatal("expected wrong secret to fail verification")
	}
}

type memSink struct {
	users   map[string]betterauth.NormalizedUser
	hashes  map[string]string
	social  []betterauth.NormalizedSocialAccount
	apiKeys []betterauth.NormalizedAPIKey
	todos   []betterauth.NormalizedTodo
	secrets []betterauth.NormalizedUserSecret
}

func (m *memSink) UpsertUser(_ context.Context, u betterauth.NormalizedUser) (string, bool, error) {
	if m.users == nil {
		m.users = map[string]betterauth.NormalizedUser{}
	}
	m.users[u.LegacyID] = u
	return "usr_" + u.LegacyID, true, nil
}
func (m *memSink) StoreLegacyHash(_ context.Context, uid, h string) (bool, error) {
	if m.hashes == nil {
		m.hashes = map[string]string{}
	}
	m.hashes[uid] = h
	return true, nil
}
func (m *memSink) UpsertSocialAccount(_ context.Context, _ string, sa betterauth.NormalizedSocialAccount) (bool, error) {
	m.social = append(m.social, sa)
	return true, nil
}
func (m *memSink) UpsertAPIKey(_ context.Context, _ string, k betterauth.NormalizedAPIKey) (bool, error) {
	m.apiKeys = append(m.apiKeys, k)
	return true, nil
}
func (m *memSink) UpsertTodo(_ context.Context, _ string, td betterauth.NormalizedTodo) (bool, error) {
	m.todos = append(m.todos, td)
	return true, nil
}
func (m *memSink) UpsertUserSecret(_ context.Context, _ string, s betterauth.NormalizedUserSecret) (bool, error) {
	m.secrets = append(m.secrets, s)
	return true, nil
}

func TestPrismaBetterAuthImporter(t *testing.T) {
	t.Parallel()

	scryptHash, err := betterauth.HashScrypt("secret1234", "0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("HashScrypt: %v", err)
	}
	apiKeyHash := betterauth.HashAPIKey("zts_live_1234567890")

	payload := `{
		"users": [
			{
				"id": "ba_user_1",
				"email": "Alice@Example.com",
				"emailVerified": 1,
				"name": "Alice",
				"image": "https://cdn.example.com/alice.png",
				"role": "admin",
				"plan": "pro",
				"polarCustomerId": "cus_polar_99",
				"createdAt": 1700000000000
			}
		],
		"accounts": [
			{
				"userId": "ba_user_1",
				"accountId": "ba_user_1",
				"providerId": "credential",
				"password": "` + scryptHash + `"
			},
			{
				"userId": "ba_user_1",
				"accountId": "gh_42",
				"providerId": "github"
			}
		],
		"apiKeys": [
			{
				"id": "ak_1",
				"userId": "ba_user_1",
				"name": "CLI",
				"prefix": "zts_",
				"key": "` + apiKeyHash + `",
				"enabled": true,
				"rateLimitMax": 100,
				"rateLimitTimeWindow": 60000
			}
		],
		"todos": [
			{
				"id": "todo_1",
				"userId": "ba_user_1",
				"title": "Migrate to Laravel Go",
				"completed": "true"
			}
		],
		"userSecrets": [
			{
				"id": "sec_1",
				"userId": "ba_user_1",
				"provider": "openai",
				"encryptedValue": "v1.iv.tag.ct",
				"last4": "9999"
			}
		]
	}`

	bundle, err := betterauth.ParseExportBundle([]byte(payload))
	if err != nil {
		t.Fatalf("ParseExportBundle: %v", err)
	}

	// Dry run does not invoke sink.
	dryCfg := betterauth.DefaultImportConfig()
	dryCfg.DryRun = true
	dryReport, err := betterauth.ImportBundle(context.Background(), dryCfg, bundle, nil)
	if err != nil {
		t.Fatalf("ImportBundle dry-run: %v", err)
	}
	if dryReport.UsersImported != 1 || dryReport.LegacyHashesStored != 1 || dryReport.TodosImported != 1 || dryReport.UserSecretsImported != 1 {
		t.Fatalf("unexpected dry-run report: %+v", dryReport)
	}

	sink := &memSink{}
	report, err := betterauth.ImportBundle(context.Background(), betterauth.DefaultImportConfig(), bundle, sink)
	if err != nil {
		t.Fatalf("ImportBundle: %v", err)
	}
	if report.UsersImported != 1 || report.SocialAccountsImported != 1 || report.APIKeysImported != 1 || report.TodosImported != 1 || report.UserSecretsImported != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	u := sink.users["ba_user_1"]
	if u.Email != "alice@example.com" || u.PolarExternalID != "ba_user_1" || u.PolarCustomerID != "cus_polar_99" || !u.EmailVerified {
		t.Fatalf("Polar IDs or email normalization wrong: %+v", u)
	}
	if sink.hashes["usr_ba_user_1"] != scryptHash {
		t.Fatalf("legacy scrypt hash not stored")
	}
}

func TestLaravelPackageRegistration(t *testing.T) {
	t.Parallel()

	secret := "laravel-betterauth-test-secret-0123456789"
	env := config.NewEnv(map[string]string{
		"APP_ENV":                   "testing",
		"APP_KEY":                   "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER":            "memory",
		"CACHE_STORE":               "memory",
		"BETTER_AUTH_SECRET":        secret,
		"BETTER_AUTH_COOKIE_PREFIX": "tinkerer-club",
	})
	app, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   config.FromEnv(env),
		Packages: []laravel.Package{betterauth.New()},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Get("/whoami", func(r *web.Request) *web.Response {
					tok, _, ok := betterauth.From(r).ExtractSessionToken(r.Request)
					if !ok {
						return web.Text("guest").WithStatus(http.StatusUnauthorized)
					}
					return web.Text("token:" + tok)
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	req := httptest.NewRequest(http.MethodGet, "http://localhost/whoami", nil)
	req.AddCookie(betterauth.NewSessionCookie("tinkerer-club", "sess_xyz", secret, betterauth.CookieOptions{}))
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || rec.Body.String() != "token:sess_xyz" {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestHardenedCookieSigningAndImporterEdgeCases(t *testing.T) {
	t.Parallel()

	// 1. Empty secret must fail closed on signing rather than emitting HMAC("", token).
	if got := betterauth.SignCookieValue("sess_abc", ""); got != "" {
		t.Fatalf("SignCookieValue with empty secret = %q, want empty", got)
	}
	if got := betterauth.SignCookieValueRaw("sess_abc", ""); got != "" {
		t.Fatalf("SignCookieValueRaw with empty secret = %q, want empty", got)
	}
	if c := betterauth.NewSessionCookie("better-auth", "sess_abc", "", betterauth.CookieOptions{}); c.Value != "" {
		t.Fatalf("NewSessionCookie with empty secret emitted value %q", c.Value)
	}

	// 2. Live ImportBundle with nil sink must return error rather than falsely reporting success.
	apiKeyHash := betterauth.HashAPIKey("zts_live_overflow_test")
	payload := `{
		"users": [
			{
				"id": "ba_u_ext",
				"email": "ext@example.com",
				"polarExternalId": "billing-ext-1"
			}
		],
		"apiKeys": [
			{
				"id": "ak_overflow",
				"userId": "ba_u_ext",
				"name": "OverflowKey",
				"key": "` + apiKeyHash + `",
				"enabled": true,
				"rateLimitTimeWindow": 9223372036854775807
			}
		],
		"todos": [
			{
				"id": "td_multiline",
				"userId": "ba_u_ext",
				"title": "Ship v0.1.1",
				"description": "Step 1\nStep 2\tDetails"
			}
		]
	}`
	bundle, err := betterauth.ParseExportBundle([]byte(payload))
	if err != nil {
		t.Fatalf("ParseExportBundle: %v", err)
	}

	liveCfg := betterauth.DefaultImportConfig()
	liveCfg.DryRun = false
	if _, err := betterauth.ImportBundle(context.Background(), liveCfg, bundle, nil); err == nil {
		t.Fatal("expected error when DryRun=false and sink=nil")
	}

	// 3. Polar external ID must populate PolarExternalID without corrupting PolarCustomerID.
	// 4. RateLimitTimeWindowMS near MaxInt64 must clamp to 2147483647 without signed overflow.
	// 5. Multiline todo descriptions with \n and \t must be preserved.
	norm, _ := betterauth.NormalizeBundle(liveCfg, bundle)
	if len(norm.Users) != 1 {
		t.Fatalf("users len = %d, want 1", len(norm.Users))
	}
	if norm.Users[0].PolarExternalID != "billing-ext-1" || norm.Users[0].PolarCustomerID != "" {
		t.Fatalf("Polar IDs wrong: ext=%q cust=%q", norm.Users[0].PolarExternalID, norm.Users[0].PolarCustomerID)
	}
	if len(norm.APIKeys) != 1 || norm.APIKeys[0].RateLimitWindowSecs == nil || *norm.APIKeys[0].RateLimitWindowSecs != 2_147_483_647 {
		t.Fatalf("overflow rateLimitTimeWindow not clamped to 2147483647: %+v", norm.APIKeys)
	}
	if len(norm.Todos) != 1 || norm.Todos[0].Description != "Step 1\nStep 2\tDetails" {
		t.Fatalf("multiline todo description lost: %+v", norm.Todos)
	}

	// 6. Service.ImportConfig honors configured AllowedRoles and AllowedPlans.
	env := config.NewEnv(map[string]string{
		"APP_ENV":        "testing",
		"APP_KEY":        "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER": "memory",
		"CACHE_STORE":    "memory",
	})
	svc := betterauth.New(func(c *betterauth.Config) {
		c.AllowedRoles = []string{"user"}
		c.AllowedPlans = []string{"free"}
	})
	app, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   config.FromEnv(env),
		Packages: []laravel.Package{svc},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	icfg := svc.ImportConfig()
	normRestricted, _ := betterauth.NormalizeBundle(icfg, &betterauth.ExportBundle{
		Users: []betterauth.ExportUserRecord{{ID: "u1", Email: "u1@example.com", Role: "superadmin", Plan: "pro"}},
	})
	if normRestricted.Users[0].Role != "user" || normRestricted.Users[0].Plan != "free" {
		t.Fatalf("Service.ImportConfig did not restrict role/plan: %+v", normRestricted.Users[0])
	}
}
