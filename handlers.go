package betterauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxAuthBodyBytes = 1 << 20

func writeJSON(w http.ResponseWriter, status int, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		status = http.StatusInternalServerError
		data = []byte(`{"code":"INTERNAL_SERVER_ERROR","message":"Internal server error"}`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"code":    code,
		"message": message,
	})
}

func writeAuthErr(w http.ResponseWriter, err error) {
	var ae *AuthError
	if errors.As(err, &ae) {
		writeError(w, ae.Status, ae.Code, ae.Message)
		return
	}
	switch {
	case errors.Is(err, ErrPasswordTooLong):
		writeError(w, http.StatusUnprocessableEntity, "PASSWORD_TOO_LONG", "Password exceeds maximum allowed length")
		return
	case errors.Is(err, ErrInvalidScryptHash):
		writeError(w, http.StatusUnprocessableEntity, "INVALID_SCRYPT_HASH", "Invalid password hash format")
		return
	case errors.Is(err, ErrScryptOverloaded):
		writeError(w, http.StatusServiceUnavailable, "AUTH_OVERLOADED", "Password verification capacity exceeded")
		return
	case errors.Is(err, ErrEmailNotConfigured):
		writeError(w, http.StatusServiceUnavailable, "EMAIL_NOT_CONFIGURED", "Transactional email provider is not configured")
		return
	}
	writeError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Internal server error")
}

func decodeJSONBody(r *http.Request, dst any) error {
	if r == nil || r.Body == nil {
		return nil
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxAuthBodyBytes+1))
	if err != nil {
		return &AuthError{Status: http.StatusBadRequest, Code: "INVALID_JSON", Message: "Invalid JSON request body"}
	}
	if len(raw) > maxAuthBodyBytes {
		return &AuthError{Status: http.StatusRequestEntityTooLarge, Code: "PAYLOAD_TOO_LARGE", Message: "Request body exceeds maximum allowed size"}
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(dst); err != nil {
		return &AuthError{Status: http.StatusBadRequest, Code: "INVALID_JSON", Message: "Invalid JSON request body"}
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return &AuthError{Status: http.StatusBadRequest, Code: "INVALID_JSON", Message: "Invalid JSON request body"}
	}
	return nil
}

// ServeHTTP dispatches all Better Auth /api/auth/* endpoints.
func (m *Manager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if m == nil || m.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "AUTH_UNAVAILABLE", "Auth manager is not initialized")
		return
	}

	subpath := r.URL.Path
	if strings.HasPrefix(subpath, m.Cfg.BasePath) {
		subpath = strings.TrimPrefix(subpath, m.Cfg.BasePath)
	}
	subpath = "/" + strings.Trim(subpath, "/")

	// CSRF / Origin guard on state-changing requests.
	if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete {
		if !m.IsTrustedRequestOrigin(r) {
			writeError(w, http.StatusForbidden, "INVALID_ORIGIN", "Invalid origin")
			return
		}
	}

	switch {
	case subpath == "/ok" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})

	case subpath == "/get-session" && r.Method == http.MethodGet:
		m.handleGetSession(w, r)

	case subpath == "/sign-up/email" && r.Method == http.MethodPost:
		m.handleSignUpEmail(w, r)

	case subpath == "/sign-in/email" && r.Method == http.MethodPost:
		m.handleSignInEmail(w, r)

	case subpath == "/sign-in/username" && r.Method == http.MethodPost:
		m.handleSignInUsername(w, r)

	case subpath == "/sign-out" && r.Method == http.MethodPost:
		m.handleSignOut(w, r)

	case subpath == "/send-verification-email" && r.Method == http.MethodPost:
		m.handleSendVerificationEmail(w, r)

	case subpath == "/verify-email" && (r.Method == http.MethodGet || r.Method == http.MethodPost):
		m.handleVerifyEmail(w, r)

	case (subpath == "/request-password-reset" || subpath == "/forget-password") && r.Method == http.MethodPost:
		m.handleRequestPasswordReset(w, r)

	case strings.HasPrefix(subpath, "/reset-password/") && r.Method == http.MethodGet:
		m.handleResetPasswordRedirect(w, r, strings.TrimPrefix(subpath, "/reset-password/"))

	case subpath == "/reset-password" && r.Method == http.MethodPost:
		m.handleResetPassword(w, r)

	case subpath == "/change-email" && r.Method == http.MethodPost:
		m.handleChangeEmail(w, r)

	case subpath == "/verify-change-email" && r.Method == http.MethodGet:
		m.handleVerifyChangeEmail(w, r)

	case subpath == "/change-password" && r.Method == http.MethodPost:
		m.handleChangePassword(w, r)

	case subpath == "/set-password" && r.Method == http.MethodPost:
		m.handleSetPassword(w, r)

	case subpath == "/update-user" && r.Method == http.MethodPost:
		m.handleUpdateUser(w, r)

	case subpath == "/is-username-available" && (r.Method == http.MethodGet || r.Method == http.MethodPost):
		m.handleIsUsernameAvailable(w, r)

	case subpath == "/list-sessions" && r.Method == http.MethodGet:
		m.handleListSessions(w, r)

	case subpath == "/revoke-session" && r.Method == http.MethodPost:
		m.handleRevokeSession(w, r)

	case subpath == "/revoke-other-sessions" && r.Method == http.MethodPost:
		m.handleRevokeOtherSessions(w, r)

	case subpath == "/revoke-sessions" && r.Method == http.MethodPost:
		m.handleRevokeAllSessions(w, r)

	case subpath == "/list-accounts" && r.Method == http.MethodGet:
		m.handleListAccounts(w, r)

	case subpath == "/unlink-account" && r.Method == http.MethodPost:
		m.handleUnlinkAccount(w, r)

	case (subpath == "/sign-in/social" || subpath == "/link-social") && r.Method == http.MethodPost:
		m.handleSocialStart(w, r, subpath == "/link-social")

	case strings.HasPrefix(subpath, "/callback/") && r.Method == http.MethodGet:
		m.handleSocialCallback(w, r, strings.TrimPrefix(subpath, "/callback/"))

	// API Key plugin endpoints
	case subpath == "/api-key/create" && r.Method == http.MethodPost:
		m.handleAPIKeyCreate(w, r)
	case subpath == "/api-key/list" && r.Method == http.MethodGet:
		m.handleAPIKeyList(w, r)
	case subpath == "/api-key/get" && r.Method == http.MethodGet:
		m.handleAPIKeyGet(w, r)
	case subpath == "/api-key/update" && r.Method == http.MethodPost:
		m.handleAPIKeyUpdate(w, r)
	case subpath == "/api-key/delete" && r.Method == http.MethodPost:
		m.handleAPIKeyDelete(w, r)
	case subpath == "/api-key/verify" && r.Method == http.MethodPost:
		m.handleAPIKeyVerify(w, r)

	// Admin plugin endpoints
	case subpath == "/admin/list-users" && r.Method == http.MethodGet:
		m.handleAdminListUsers(w, r)
	case subpath == "/admin/impersonate-user" && r.Method == http.MethodPost:
		m.handleAdminImpersonateUser(w, r)
	case subpath == "/admin/stop-impersonating" && r.Method == http.MethodPost:
		m.handleAdminStopImpersonating(w, r)
	case subpath == "/admin/ban-user" && r.Method == http.MethodPost:
		m.handleAdminBanUser(w, r)
	case subpath == "/admin/unban-user" && r.Method == http.MethodPost:
		m.handleAdminUnbanUser(w, r)
	case subpath == "/admin/set-role" && r.Method == http.MethodPost:
		m.handleAdminSetRole(w, r)
	case subpath == "/admin/revoke-user-sessions" && r.Method == http.MethodPost:
		m.handleAdminRevokeUserSessions(w, r)
	case subpath == "/admin/remove-user" && r.Method == http.MethodPost:
		m.handleAdminRemoveUser(w, r)

	default:
		writeError(w, http.StatusNotFound, "NOT_FOUND", "Auth endpoint not found")
	}
}

func (m *Manager) requireSession(w http.ResponseWriter, r *http.Request) *SessionEnvelope {
	env, _, err := m.ResolveRequest(r.Context(), r)
	if err != nil {
		writeAuthErr(w, err)
		return nil
	}
	if env == nil {
		writeAuthErr(w, ErrUnauthorized)
		return nil
	}
	return env
}

func (m *Manager) requireAdminSession(w http.ResponseWriter, r *http.Request) *SessionEnvelope {
	env := m.requireSession(w, r)
	if env == nil {
		return nil
	}
	if !m.isAdminRole(env.User.Role) {
		writeAuthErr(w, ErrForbidden)
		return nil
	}
	return env
}

// --- Core Session & Email/Password Endpoints ---

func (m *Manager) handleGetSession(w http.ResponseWriter, r *http.Request) {
	env, refreshed, err := m.ResolveRequest(r.Context(), r)
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	if env == nil {
		writeJSON(w, http.StatusOK, nil)
		return
	}
	if refreshed && env.Session.Token != "" {
		m.SetSessionCookie(w, r, env.Session.Token)
	}
	writeJSON(w, http.StatusOK, env)
}

func (m *Manager) handleSignUpEmail(w http.ResponseWriter, r *http.Request) {
	if m.Cfg.DisableSignUp {
		writeError(w, http.StatusForbidden, "SIGNUP_DISABLED", "New account registration is disabled")
		return
	}
	if m.Cfg.DisableEmailPassword {
		writeError(w, http.StatusForbidden, "EMAIL_PASSWORD_DISABLED", "Email and password authentication is disabled")
		return
	}
	var body struct {
		Email       string  `json:"email"`
		Password    string  `json:"password"`
		Name        string  `json:"name"`
		Username    *string `json:"username"`
		Image       string  `json:"image"`
		CallbackURL string  `json:"callbackURL"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	email, ok := NormalizeEmail(body.Email)
	if !ok {
		writeError(w, http.StatusBadRequest, "INVALID_EMAIL", "Please enter a valid email address")
		return
	}
	if pwErr := m.validateNewPassword(body.Password); pwErr != nil {
		writeAuthErr(w, pwErr)
		return
	}
	if m.Cfg.RequireEmailVerification && m.Cfg.SendMail == nil {
		writeError(w, http.StatusServiceUnavailable, "EMAIL_NOT_CONFIGURED", "Transactional email provider is not configured")
		return
	}

	if existing, err := m.Store.GetUserByEmail(r.Context(), email); err == nil && existing != nil {
		writeError(w, http.StatusUnprocessableEntity, "USER_ALREADY_EXISTS", "User already exists")
		return
	} else if err != nil && !errors.Is(err, ErrNotFound) {
		writeAuthErr(w, err)
		return
	}

	var usernamePtr, displayUsernamePtr *string
	if body.Username != nil && strings.TrimSpace(*body.Username) != "" {
		rawU := strings.TrimSpace(*body.Username)
		if !isValidUsername(rawU) {
			writeError(w, http.StatusBadRequest, "INVALID_USERNAME", "Username contains invalid characters or length")
			return
		}
		normU := strings.ToLower(rawU)
		if existing, err := m.Store.GetUserByUsername(r.Context(), normU); err == nil && existing != nil {
			writeError(w, http.StatusUnprocessableEntity, "USERNAME_IS_ALREADY_TAKEN", "Username is already taken")
			return
		}
		usernamePtr = &normU
		displayUsernamePtr = &rawU
	}

	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = strings.SplitN(email, "@", 2)[0]
	}
	var imgPtr *string
	if clean := SanitizeAvatarURL(body.Image); clean != "" {
		imgPtr = &clean
	}

	passHash, err := m.hashPassword(r.Context(), body.Password)
	if err != nil {
		writeAuthErr(w, err)
		return
	}

	now := m.now()
	user := &User{
		ID:              newID("usr"),
		Name:            name,
		Email:           email,
		EmailVerified:   false,
		Image:           imgPtr,
		Username:        usernamePtr,
		DisplayUsername: displayUsernamePtr,
		Role:            "user",
		Banned:          false,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := m.Store.CreateUser(r.Context(), user); err != nil {
		if errors.Is(err, ErrConflict) {
			writeError(w, http.StatusUnprocessableEntity, "USER_ALREADY_EXISTS", "User already exists")
			return
		}
		writeAuthErr(w, err)
		return
	}

	acc := &Account{
		ID:         newID("acc"),
		AccountID:  user.ID,
		ProviderID: "credential",
		UserID:     user.ID,
		Password:   &passHash,
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if err := m.Store.CreateAccount(r.Context(), acc); err != nil {
		m.RollbackCreatedUser(r.Context(), user.ID, user.Email)
		writeAuthErr(w, err)
		return
	}

	if m.Cfg.UserCreateAfter != nil {
		if err := m.Cfg.UserCreateAfter(r.Context(), user); err != nil {
			m.RollbackCreatedUser(r.Context(), user.ID, user.Email)
			writeAuthErr(w, err)
			return
		}
	}

	if m.Cfg.RequireEmailVerification {
		_, verID, err := m.IssueAndSendVerificationEmail(r.Context(), user, body.CallbackURL)
		if err != nil {
			// FK-safe rollback: delete account + verification rows BEFORE deleting user.
			m.RollbackCreatedUser(r.Context(), user.ID, user.Email, verID)
			writeError(w, http.StatusInternalServerError, "VERIFICATION_EMAIL_FAILED", "Failed to send verification email. Please try again.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"token": nil,
			"user":  user,
		})
		return
	}

	env, err := m.CreateSession(r.Context(), user.ID, r, nil)
	if err != nil {
		m.RollbackCreatedUser(r.Context(), user.ID, user.Email)
		writeAuthErr(w, err)
		return
	}
	m.SetSessionCookie(w, r, env.Session.Token)
	writeJSON(w, http.StatusOK, map[string]any{
		"token": env.Session.Token,
		"user":  env.User,
	})
}

func (m *Manager) finishCredentialSignIn(w http.ResponseWriter, r *http.Request, user *User, password, callbackURL string, invalidCode string) {
	acc, err := m.Store.GetCredentialAccount(r.Context(), user.ID)
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusUnauthorized, invalidCode, "Invalid credentials")
		return
	}
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	if acc == nil {
		writeAuthErr(w, errors.New("betterauth: unexpected nil credential account"))
		return
	}
	matched, err := m.verifyAndMaybeUpgradePassword(r.Context(), acc, password)
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	if !matched {
		writeError(w, http.StatusUnauthorized, invalidCode, "Invalid credentials")
		return
	}
	if user.IsBannedAt(m.now()) {
		msg := "User is banned"
		if user.BanReason != nil && strings.TrimSpace(*user.BanReason) != "" {
			msg = *user.BanReason
		}
		writeError(w, http.StatusForbidden, "BANNED_USER", msg)
		return
	}
	if m.Cfg.RequireEmailVerification && !user.EmailVerified {
		writeAuthErr(w, ErrEmailNotVerified)
		return
	}
	env, err := m.CreateSession(r.Context(), user.ID, r, nil)
	if err != nil {
		m.RollbackCreatedUser(r.Context(), user.ID, user.Email)
		writeAuthErr(w, err)
		return
	}
	m.SetSessionCookie(w, r, env.Session.Token)
	resp := map[string]any{
		"redirect": false,
		"token":    env.Session.Token,
		"user":     env.User,
	}
	if safeCB := strings.TrimSpace(callbackURL); safeCB != "" {
		resp["url"] = m.ResolveSafeRedirectPath(safeCB, "/")
	}
	writeJSON(w, http.StatusOK, resp)
}

func (m *Manager) handleSignInEmail(w http.ResponseWriter, r *http.Request) {
	if m.Cfg.DisableEmailPassword {
		writeError(w, http.StatusForbidden, "EMAIL_PASSWORD_DISABLED", "Email and password authentication is disabled")
		return
	}
	var body struct {
		Email       string `json:"email"`
		Password    string `json:"password"`
		CallbackURL string `json:"callbackURL"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	email, ok := NormalizeEmail(body.Email)
	if !ok || body.Password == "" {
		writeAuthErr(w, ErrInvalidCredentials)
		return
	}
	user, err := m.Store.GetUserByEmail(r.Context(), email)
	if errors.Is(err, ErrNotFound) {
		writeAuthErr(w, ErrInvalidCredentials)
		return
	}
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	m.finishCredentialSignIn(w, r, user, body.Password, body.CallbackURL, "INVALID_EMAIL_OR_PASSWORD")
}

func (m *Manager) handleSignInUsername(w http.ResponseWriter, r *http.Request) {
	if m.Cfg.DisableEmailPassword {
		writeError(w, http.StatusForbidden, "EMAIL_PASSWORD_DISABLED", "Email and password authentication is disabled")
		return
	}
	var body struct {
		Username    string `json:"username"`
		Password    string `json:"password"`
		CallbackURL string `json:"callbackURL"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	uname := strings.ToLower(strings.TrimSpace(body.Username))
	if uname == "" || body.Password == "" {
		writeError(w, http.StatusUnauthorized, "INVALID_USERNAME_OR_PASSWORD", "Invalid username or password")
		return
	}
	user, err := m.Store.GetUserByUsername(r.Context(), uname)
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusUnauthorized, "INVALID_USERNAME_OR_PASSWORD", "Invalid username or password")
		return
	}
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	m.finishCredentialSignIn(w, r, user, body.Password, body.CallbackURL, "INVALID_USERNAME_OR_PASSWORD")
}

func (m *Manager) handleSignOut(w http.ResponseWriter, r *http.Request) {
	if tok, _, ok := ExtractSessionToken(r, m.Cfg.CookiePrefix, m.Cfg.Secret); ok && tok != "" {
		_ = m.Store.DeleteSessionByToken(r.Context(), tok)
	}
	m.ClearSessionCookies(w, r)
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

// --- Email Verification ---

func (m *Manager) handleSendVerificationEmail(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email       string `json:"email"`
		CallbackURL string `json:"callbackURL"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	email, ok := NormalizeEmail(body.Email)
	if !ok {
		writeError(w, http.StatusBadRequest, "INVALID_EMAIL", "Please enter a valid email address")
		return
	}
	user, err := m.Store.GetUserByEmail(r.Context(), email)
	if errors.Is(err, ErrNotFound) {
		writeJSON(w, http.StatusOK, map[string]bool{"status": true})
		return
	}
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	if user.EmailVerified {
		writeError(w, http.StatusBadRequest, "EMAIL_ALREADY_VERIFIED", "Email is already verified")
		return
	}

	status, _, err := m.IssueAndSendVerificationEmail(r.Context(), user, body.CallbackURL)
	if err != nil {
		var ae *AuthError
		if errors.As(err, &ae) {
			if status.CanResendAt != nil {
				if at, parseErr := time.Parse(time.RFC3339, *status.CanResendAt); parseErr == nil {
					w.Header().Set("Retry-After", strconv.Itoa(max(int(at.Sub(m.now()).Seconds()), 1)))
				}
			}
			writeJSON(w, ae.Status, map[string]any{
				"code":    ae.Code,
				"message": ae.Message,
				"resend":  status,
			})
			return
		}
		writeError(w, http.StatusInternalServerError, "VERIFICATION_EMAIL_FAILED", "Failed to send verification email")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": true,
		"resend": status,
	})
}

func (m *Manager) handleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	callbackURL := strings.TrimSpace(r.URL.Query().Get("callbackURL"))
	if r.Method == http.MethodPost && token == "" {
		var body struct {
			Token       string `json:"token"`
			CallbackURL string `json:"callbackURL"`
		}
		_ = decodeJSONBody(r, &body)
		token = strings.TrimSpace(body.Token)
		if callbackURL == "" {
			callbackURL = strings.TrimSpace(body.CallbackURL)
		}
	}
	wantsJSON := r.Method == http.MethodPost || strings.Contains(r.Header.Get("Accept"), "application/json")
	safeCallback := m.ResolveSafeRedirectPath(callbackURL, m.Cfg.EmailVerificationCallbackURL)

	fail := func(code, msg string) {
		if wantsJSON {
			writeError(w, http.StatusBadRequest, code, msg)
			return
		}
		http.Redirect(w, r, appendQueryParam(safeCallback, "error", strings.ToLower(code)), http.StatusFound)
	}
	if token == "" {
		fail("INVALID_TOKEN", "Verification token is required")
		return
	}

	v, err := m.Store.ConsumeVerification(r.Context(), "verify-email:"+token, m.now())
	if errors.Is(err, ErrTokenExpired) {
		fail("TOKEN_EXPIRED", "Verification token has expired")
		return
	}
	if errors.Is(err, ErrNotFound) {
		fail("INVALID_TOKEN", "Invalid verification token")
		return
	}
	if err != nil {
		writeAuthErr(w, err)
		return
	}

	var payload struct {
		UserID string `json:"userId"`
		Email  string `json:"email"`
	}
	if json.Unmarshal([]byte(v.Value), &payload) != nil || payload.UserID == "" {
		// Support plain email value as well.
		if u, uErr := m.Store.GetUserByEmail(r.Context(), v.Value); uErr == nil && u != nil {
			payload.UserID = u.ID
			payload.Email = u.Email
		} else {
			fail("INVALID_TOKEN", "Invalid verification payload")
			return
		}
	}

	verified := true
	user, err := m.Store.UpdateUser(r.Context(), payload.UserID, UpdateUserInput{
		EmailVerified: &verified,
		UpdatedAt:     m.now(),
	})
	if errors.Is(err, ErrNotFound) {
		fail("USER_NOT_FOUND", "User not found")
		return
	}
	if err != nil {
		if wantsJSON {
			writeAuthErr(w, err)
			return
		}
		http.Redirect(w, r, appendQueryParam(safeCallback, "error", "internal_error"), http.StatusFound)
		return
	}

	if m.Cfg.AutoSignInAfterVerification && !user.IsBannedAt(m.now()) {
		if env, sErr := m.CreateSession(r.Context(), user.ID, r, nil); sErr == nil {
			m.SetSessionCookie(w, r, env.Session.Token)
		}
	}
	if wantsJSON {
		writeJSON(w, http.StatusOK, map[string]any{"status": true, "user": user})
		return
	}
	http.Redirect(w, r, safeCallback, http.StatusFound)
}

// --- Password Reset & Change Password ---

func (m *Manager) handleRequestPasswordReset(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email      string `json:"email"`
		RedirectTo string `json:"redirectTo"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	email, ok := NormalizeEmail(body.Email)
	if !ok {
		writeError(w, http.StatusBadRequest, "INVALID_EMAIL", "Please enter a valid email address")
		return
	}
	user, err := m.Store.GetUserByEmail(r.Context(), email)
	if errors.Is(err, ErrNotFound) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  true,
			"message": "If this email exists in our system, check your email for the reset link",
		})
		return
	}
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	if err := m.IssueAndSendPasswordResetEmail(r.Context(), user, body.RedirectTo); err != nil {
		writeError(w, http.StatusInternalServerError, "RESET_EMAIL_FAILED", "Failed to send password reset email")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  true,
		"message": "If this email exists in our system, check your email for the reset link",
	})
}

func (m *Manager) handleResetPasswordRedirect(w http.ResponseWriter, r *http.Request, token string) {
	cb := m.ResolveSafeRedirectPath(r.URL.Query().Get("callbackURL"), m.Cfg.PasswordResetPath)
	v, err := m.Store.GetVerification(r.Context(), "reset-password:"+strings.TrimSpace(token))
	if err != nil || !v.ExpiresAt.After(m.now()) {
		http.Redirect(w, r, appendQueryParam(cb, "error", "INVALID_TOKEN"), http.StatusFound)
		return
	}
	http.Redirect(w, r, appendQueryParam(cb, "token", token), http.StatusFound)
}

func (m *Manager) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NewPassword string `json:"newPassword"`
		Token       string `json:"token"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	token := strings.TrimSpace(body.Token)
	if token == "" {
		token = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if token == "" {
		writeError(w, http.StatusBadRequest, "INVALID_TOKEN", "Reset token is required")
		return
	}
	if pwErr := m.validateNewPassword(body.NewPassword); pwErr != nil {
		writeAuthErr(w, pwErr)
		return
	}

	// Atomically consume token before mutating password so replay is impossible.
	v, err := m.Store.ConsumeVerification(r.Context(), "reset-password:"+token, m.now())
	if errors.Is(err, ErrTokenExpired) {
		writeError(w, http.StatusBadRequest, "TOKEN_EXPIRED", "Password reset link has expired")
		return
	}
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusBadRequest, "INVALID_TOKEN", "Invalid or expired password reset link")
		return
	}
	if err != nil {
		writeAuthErr(w, err)
		return
	}

	userID := strings.TrimSpace(v.Value)
	newHash, err := m.hashPassword(r.Context(), body.NewPassword)
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	now := m.now()

	acc, err := m.Store.GetCredentialAccount(r.Context(), userID)
	if errors.Is(err, ErrNotFound) {
		err = m.Store.CreateAccount(r.Context(), &Account{
			ID:         newID("acc"),
			AccountID:  userID,
			ProviderID: "credential",
			UserID:     userID,
			Password:   &newHash,
			CreatedAt:  now,
			UpdatedAt:  now,
		})
	} else if err == nil && acc != nil {
		err = m.Store.UpdateAccountPassword(r.Context(), acc.ID, newHash, now)
	}
	if err != nil {
		writeAuthErr(w, err)
		return
	}

	// Invalidate all existing sessions after password reset!
	if err := m.Store.DeleteUserSessions(r.Context(), userID); err != nil {
		writeAuthErr(w, err)
		return
	}
	m.ClearSessionCookies(w, r)
	writeJSON(w, http.StatusOK, map[string]bool{"status": true})
}

func (m *Manager) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	env := m.requireSession(w, r)
	if env == nil {
		return
	}
	var body struct {
		CurrentPassword     string `json:"currentPassword"`
		NewPassword         string `json:"newPassword"`
		RevokeOtherSessions bool   `json:"revokeOtherSessions"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	if pwErr := m.validateNewPassword(body.NewPassword); pwErr != nil {
		writeAuthErr(w, pwErr)
		return
	}
	acc, err := m.Store.GetCredentialAccount(r.Context(), env.User.ID)
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusBadRequest, "CREDENTIAL_ACCOUNT_NOT_FOUND", "No password-based account found")
		return
	}
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	if acc == nil {
		writeAuthErr(w, errors.New("betterauth: unexpected nil credential account"))
		return
	}
	matched, err := m.verifyAndMaybeUpgradePassword(r.Context(), acc, body.CurrentPassword)
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	if !matched {
		writeError(w, http.StatusBadRequest, "INVALID_PASSWORD", "Current password is incorrect")
		return
	}
	newHash, err := m.hashPassword(r.Context(), body.NewPassword)
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	if err := m.Store.UpdateAccountPassword(r.Context(), acc.ID, newHash, m.now()); err != nil {
		writeAuthErr(w, err)
		return
	}
	if body.RevokeOtherSessions && env.Session.Token != "" {
		_ = m.Store.DeleteOtherUserSessions(r.Context(), env.User.ID, env.Session.Token)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token": env.Session.Token,
		"user":  env.User,
	})
}

func (m *Manager) handleSetPassword(w http.ResponseWriter, r *http.Request) {
	env := m.requireSession(w, r)
	if env == nil {
		return
	}
	var body struct {
		NewPassword string `json:"newPassword"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	if pwErr := m.validateNewPassword(body.NewPassword); pwErr != nil {
		writeAuthErr(w, pwErr)
		return
	}
	newHash, err := m.hashPassword(r.Context(), body.NewPassword)
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	now := m.now()
	acc, err := m.Store.GetCredentialAccount(r.Context(), env.User.ID)
	if errors.Is(err, ErrNotFound) {
		err = m.Store.CreateAccount(r.Context(), &Account{
			ID:         newID("acc"),
			AccountID:  env.User.ID,
			ProviderID: "credential",
			UserID:     env.User.ID,
			Password:   &newHash,
			CreatedAt:  now,
			UpdatedAt:  now,
		})
	} else if err == nil && acc != nil {
		err = m.Store.UpdateAccountPassword(r.Context(), acc.ID, newHash, now)
	}
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"status": true})
}

// --- Change Email, Profile Update & Username Availability ---

func (m *Manager) handleChangeEmail(w http.ResponseWriter, r *http.Request) {
	if !m.Cfg.EnableChangeEmail {
		writeError(w, http.StatusForbidden, "CHANGE_EMAIL_DISABLED", "Changing email is disabled")
		return
	}
	env := m.requireSession(w, r)
	if env == nil {
		return
	}
	var body struct {
		NewEmail    string `json:"newEmail"`
		CallbackURL string `json:"callbackURL"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	newEmail, ok := NormalizeEmail(body.NewEmail)
	if !ok {
		writeError(w, http.StatusBadRequest, "INVALID_EMAIL", "Please enter a valid email address")
		return
	}
	if existing, err := m.Store.GetUserByEmail(r.Context(), newEmail); err == nil && existing != nil && existing.ID != env.User.ID {
		writeError(w, http.StatusUnprocessableEntity, "EMAIL_ALREADY_IN_USE", "That email is already in use")
		return
	}
	if err := m.IssueAndSendChangeEmailConfirmation(r.Context(), &env.User, newEmail, body.CallbackURL); err != nil {
		writeError(w, http.StatusInternalServerError, "EMAIL_SEND_FAILED", "Failed to send change email confirmation")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": true, "message": "Verification email sent"})
}

func (m *Manager) handleVerifyChangeEmail(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	safeCB := m.ResolveSafeRedirectPath(r.URL.Query().Get("callbackURL"), "/settings")
	if token == "" {
		http.Redirect(w, r, appendQueryParam(safeCB, "error", "invalid_token"), http.StatusFound)
		return
	}
	v, err := m.Store.ConsumeVerification(r.Context(), "change-email:"+token, m.now())
	if err != nil {
		errCode := "invalid_token"
		if errors.Is(err, ErrTokenExpired) {
			errCode = "token_expired"
		}
		http.Redirect(w, r, appendQueryParam(safeCB, "error", errCode), http.StatusFound)
		return
	}
	var payload struct {
		UserID   string `json:"userId"`
		NewEmail string `json:"newEmail"`
	}
	if json.Unmarshal([]byte(v.Value), &payload) != nil || payload.UserID == "" || payload.NewEmail == "" {
		http.Redirect(w, r, appendQueryParam(safeCB, "error", "invalid_token"), http.StatusFound)
		return
	}
	verified := true
	if _, err := m.Store.UpdateUser(r.Context(), payload.UserID, UpdateUserInput{
		Email:         &payload.NewEmail,
		EmailVerified: &verified,
		UpdatedAt:     m.now(),
	}); err != nil {
		errCode := "internal_error"
		if errors.Is(err, ErrConflict) {
			errCode = "email_taken"
		} else if errors.Is(err, ErrNotFound) {
			errCode = "user_not_found"
		}
		http.Redirect(w, r, appendQueryParam(safeCB, "error", errCode), http.StatusFound)
		return
	}
	http.Redirect(w, r, safeCB, http.StatusFound)
}

func (m *Manager) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	env := m.requireSession(w, r)
	if env == nil {
		return
	}
	var body struct {
		Name            *string `json:"name"`
		Image           *string `json:"image"`
		Username        *string `json:"username"`
		DisplayUsername *string `json:"displayUsername"`
		Timezone        *string `json:"timezone"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}

	patch := UpdateUserInput{UpdatedAt: m.now()}
	if body.Name != nil {
		n := strings.TrimSpace(*body.Name)
		patch.Name = &n
	}
	if body.Image != nil {
		raw := strings.TrimSpace(*body.Image)
		if raw == "" {
			patch.ClearImage = true
		} else if clean := SanitizeAvatarURL(raw); clean != "" {
			patch.Image = &clean
		} else {
			writeError(w, http.StatusBadRequest, "INVALID_IMAGE_URL", "Image must be a valid http(s) URL")
			return
		}
	}
	if body.Username != nil {
		raw := strings.TrimSpace(*body.Username)
		if !isValidUsername(raw) {
			writeError(w, http.StatusBadRequest, "INVALID_USERNAME", "Username contains invalid characters or length")
			return
		}
		norm := strings.ToLower(raw)
		if existing, err := m.Store.GetUserByUsername(r.Context(), norm); err == nil && existing != nil && existing.ID != env.User.ID {
			writeError(w, http.StatusUnprocessableEntity, "USERNAME_IS_ALREADY_TAKEN", "Username is already taken")
			return
		}
		patch.Username = &norm
		if body.DisplayUsername == nil {
			patch.DisplayUsername = &raw
		}
	}
	if body.DisplayUsername != nil {
		d := strings.TrimSpace(*body.DisplayUsername)
		patch.DisplayUsername = &d
	}
	if body.Timezone != nil && strings.TrimSpace(*body.Timezone) != "" {
		tz := strings.TrimSpace(*body.Timezone)
		patch.Timezone = &tz
	}

	updated, err := m.Store.UpdateUser(r.Context(), env.User.ID, patch)
	if errors.Is(err, ErrConflict) {
		writeError(w, http.StatusUnprocessableEntity, "USERNAME_IS_ALREADY_TAKEN", "Username is already taken")
		return
	}
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": true, "user": updated})
}

func (m *Manager) handleIsUsernameAvailable(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.URL.Query().Get("username"))
	if r.Method == http.MethodPost {
		var body struct {
			Username string `json:"username"`
		}
		if err := decodeJSONBody(r, &body); err != nil {
			writeAuthErr(w, err)
			return
		}
		if strings.TrimSpace(body.Username) != "" {
			username = strings.TrimSpace(body.Username)
		}
	}
	if !isValidUsername(username) {
		writeJSON(w, http.StatusOK, map[string]bool{"available": false})
		return
	}
	_, err := m.Store.GetUserByUsername(r.Context(), strings.ToLower(username))
	if errors.Is(err, ErrNotFound) {
		writeJSON(w, http.StatusOK, map[string]bool{"available": true})
		return
	}
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"available": false})
}

// --- Session & Account Management ---

func (m *Manager) handleListSessions(w http.ResponseWriter, r *http.Request) {
	env := m.requireSession(w, r)
	if env == nil {
		return
	}
	sessions, err := m.Store.ListSessionsByUser(r.Context(), env.User.ID, m.now())
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sessions)
}

func (m *Manager) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	env := m.requireSession(w, r)
	if env == nil {
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	sess, err := m.Store.GetSessionByToken(r.Context(), strings.TrimSpace(body.Token))
	if err == nil && sess != nil && sess.UserID == env.User.ID {
		_ = m.Store.DeleteSessionByToken(r.Context(), sess.Token)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"status": true})
}

func (m *Manager) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	env := m.requireSession(w, r)
	if env == nil {
		return
	}
	if err := m.Store.DeleteOtherUserSessions(r.Context(), env.User.ID, env.Session.Token); err != nil {
		writeAuthErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"status": true})
}

func (m *Manager) handleRevokeAllSessions(w http.ResponseWriter, r *http.Request) {
	env := m.requireSession(w, r)
	if env == nil {
		return
	}
	if err := m.Store.DeleteUserSessions(r.Context(), env.User.ID); err != nil {
		writeAuthErr(w, err)
		return
	}
	m.ClearSessionCookies(w, r)
	writeJSON(w, http.StatusOK, map[string]bool{"status": true})
}

func (m *Manager) handleListAccounts(w http.ResponseWriter, r *http.Request) {
	env := m.requireSession(w, r)
	if env == nil {
		return
	}
	accounts, err := m.Store.ListAccountsByUser(r.Context(), env.User.ID)
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, accounts)
}

func (m *Manager) handleUnlinkAccount(w http.ResponseWriter, r *http.Request) {
	env := m.requireSession(w, r)
	if env == nil {
		return
	}
	var body struct {
		ProviderID string `json:"providerId"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	providerID := strings.ToLower(strings.TrimSpace(body.ProviderID))
	if providerID == "" || providerID == "credential" {
		writeError(w, http.StatusBadRequest, "INVALID_PROVIDER", "Cannot unlink this provider")
		return
	}
	accounts, err := m.Store.ListAccountsByUser(r.Context(), env.User.ID)
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	if len(accounts) <= 1 {
		writeError(w, http.StatusBadRequest, "CANNOT_UNLINK_LAST_ACCOUNT", "Cannot unlink your only sign-in method")
		return
	}
	if err := m.Store.DeleteAccount(r.Context(), env.User.ID, providerID); err != nil {
		writeAuthErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"status": true})
}

// --- Social OAuth State, Linking & Scope-Preservation Callback ---

func (m *Manager) handleSocialStart(w http.ResponseWriter, r *http.Request, isLink bool) {
	var body struct {
		Provider    string   `json:"provider"`
		CallbackURL string   `json:"callbackURL"`
		Scopes      []string `json:"scopes"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	provider := strings.ToLower(strings.TrimSpace(body.Provider))
	pCfg, ok := m.Cfg.OAuthProviders[provider]
	if !ok || pCfg.ClientID == "" {
		writeError(w, http.StatusBadRequest, "PROVIDER_NOT_CONFIGURED", "OAuth provider is not configured")
		return
	}

	var linkUserID string
	env, _, _ := m.ResolveRequest(r.Context(), r)
	if isLink {
		if env == nil {
			writeAuthErr(w, ErrUnauthorized)
			return
		}
		linkUserID = env.User.ID
	} else if env != nil {
		linkUserID = env.User.ID
	}

	callbackURL := m.ResolveSafeRedirectPath(body.CallbackURL, m.Cfg.DefaultOAuthCallbackURL)
	state := randomURLToken(24)
	now := m.now()

	payload, _ := json.Marshal(map[string]string{
		"provider":    provider,
		"callbackURL": callbackURL,
		"linkUserId":  linkUserID,
	})
	if err := m.Store.CreateVerification(r.Context(), &Verification{
		ID:         newID("ver"),
		Identifier: "oauth-state:" + state,
		Value:      string(payload),
		ExpiresAt:  now.Add(15 * time.Minute),
		CreatedAt:  now,
		UpdatedAt:  now,
	}); err != nil {
		writeAuthErr(w, err)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     m.oauthStateCookieName(),
		Value:    SignCookieValue(state, m.Cfg.Secret),
		Path:     "/",
		HttpOnly: true,
		Secure:   m.isSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   900,
	})

	redirectURI := m.ResolveAbsoluteAuthURL(m.Cfg.BasePath+"/callback/"+provider, m.Cfg.BasePath+"/callback/"+provider)
	scopes := body.Scopes
	if len(scopes) == 0 {
		scopes = pCfg.Scopes
	}
	authBase := strings.TrimSpace(pCfg.AuthURL)
	if authBase == "" {
		switch provider {
		case "github":
			authBase = "https://github.com/login/oauth/authorize"
			if len(scopes) == 0 {
				scopes = []string{"read:user", "user:email"}
			}
		case "google":
			authBase = "https://accounts.google.com/o/oauth2/v2/auth"
			if len(scopes) == 0 {
				scopes = []string{"openid", "email", "profile"}
			}
		default:
			writeError(w, http.StatusBadRequest, "PROVIDER_NOT_CONFIGURED", "OAuth provider AuthURL is missing")
			return
		}
	}

	q := url.Values{
		"client_id":    {pCfg.ClientID},
		"redirect_uri": {redirectURI},
		"state":        {state},
	}
	if len(scopes) > 0 {
		q.Set("scope", strings.Join(scopes, " "))
	}
	if provider == "google" {
		q.Set("response_type", "code")
	}

	authURL, err := url.Parse(authBase)
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	params := authURL.Query()
	for k, vals := range q {
		params[k] = vals
	}
	authURL.RawQuery = params.Encode()

	writeJSON(w, http.StatusOK, map[string]any{
		"url":      authURL.String(),
		"redirect": true,
	})
}

func (m *Manager) handleSocialCallback(w http.ResponseWriter, r *http.Request, provider string) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	state := strings.TrimSpace(r.URL.Query().Get("state"))
	if code == "" || state == "" {
		http.Redirect(w, r, "/signin?error=oauth_invalid_callback", http.StatusFound)
		return
	}

	verifiedState, ok := ExtractSignedCookie(r, m.oauthStateCookieName(), m.Cfg.Secret)
	if !ok || verifiedState != state {
		http.Redirect(w, r, "/signin?error=invalid_state", http.StatusFound)
		return
	}

	// Clear OAuth state cookie.
	http.SetCookie(w, &http.Cookie{
		Name:     m.oauthStateCookieName(),
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   m.isSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
	})

	v, err := m.Store.ConsumeVerification(r.Context(), "oauth-state:"+state, m.now())
	if err != nil {
		http.Redirect(w, r, "/signin?error=expired_state", http.StatusFound)
		return
	}
	var stateMeta struct {
		Provider    string `json:"provider"`
		CallbackURL string `json:"callbackURL"`
		LinkUserID  string `json:"linkUserId"`
	}
	_ = json.Unmarshal([]byte(v.Value), &stateMeta)
	if stateMeta.Provider != provider {
		http.Redirect(w, r, "/signin?error=provider_mismatch", http.StatusFound)
		return
	}
	callbackURL := m.ResolveSafeRedirectPath(stateMeta.CallbackURL, m.Cfg.DefaultOAuthCallbackURL)

	pCfg, configured := m.Cfg.OAuthProviders[provider]
	if !configured {
		http.Redirect(w, r, "/signin?error=provider_not_supported", http.StatusFound)
		return
	}

	redirectURI := m.ResolveAbsoluteAuthURL(m.Cfg.BasePath+"/callback/"+provider, m.Cfg.BasePath+"/callback/"+provider)
	profile, err := m.exchangeOAuthCode(r.Context(), provider, pCfg, code, redirectURI)
	if err != nil || strings.TrimSpace(profile.AccountID) == "" {
		http.Redirect(w, r, "/signin?error=oauth_exchange_failed", http.StatusFound)
		return
	}

	userID, err := m.upsertOAuthAccount(r.Context(), provider, stateMeta.LinkUserID, profile)
	if err != nil {
		if errors.Is(err, errSignupDisabled) {
			http.Redirect(w, r, "/signin?error=signup_disabled", http.StatusFound)
			return
		}
		http.Redirect(w, r, "/signin?error=oauth_account_error", http.StatusFound)
		return
	}

	if stateMeta.LinkUserID != "" {
		http.Redirect(w, r, callbackURL, http.StatusFound)
		return
	}

	env, err := m.CreateSession(r.Context(), userID, r, nil)
	if err != nil {
		http.Redirect(w, r, "/signin?error=session_failed", http.StatusFound)
		return
	}
	m.SetSessionCookie(w, r, env.Session.Token)
	http.Redirect(w, r, callbackURL, http.StatusFound)
}

var errSignupDisabled = errors.New("betterauth: signup disabled")

func (m *Manager) applyScopePreserver(ctx context.Context, provider, userID string, existing *Account, profile OAuthProfile) (accessToken, refreshToken, idToken, scope string, err error) {
	accessToken = profile.AccessToken
	refreshToken = profile.RefreshToken
	idToken = profile.IDToken
	scope = profile.Scope
	if m.Cfg.OAuthScopePreserver == nil || existing == nil {
		return accessToken, refreshToken, idToken, scope, nil
	}
	dec, err := m.Cfg.OAuthScopePreserver(ctx, OAuthTokenLinkInput{
		Provider:      provider,
		UserID:        userID,
		AccountID:     profile.AccountID,
		Existing:      existing,
		IncomingToken: profile.AccessToken,
		IncomingScope: profile.Scope,
		Incoming:      profile,
	})
	if err != nil {
		return "", "", "", "", err
	}
	if dec.AccessToken != "" {
		accessToken = dec.AccessToken
	}
	if dec.RefreshToken != "" {
		refreshToken = dec.RefreshToken
	}
	if dec.IDToken != "" {
		idToken = dec.IDToken
	}
	if dec.Scope != "" {
		scope = dec.Scope
	}
	return accessToken, refreshToken, idToken, scope, nil
}

func optionalStrPtr(s string) *string {
	if s == "" {
		return nil
	}
	v := s
	return &v
}

func (m *Manager) upsertOAuthAccount(ctx context.Context, provider, linkUserID string, profile OAuthProfile) (string, error) {
	now := m.now()

	// 1. Explicit account linking for an already authenticated user.
	if linkUserID != "" {
		existing, err := m.Store.GetUserOAuthAccount(ctx, linkUserID, provider)
		if errors.Is(err, ErrNotFound) {
			if err := m.Store.CreateAccount(ctx, &Account{
				ID:           newID("acc"),
				AccountID:    profile.AccountID,
				ProviderID:   provider,
				UserID:       linkUserID,
				AccessToken:  optionalStrPtr(profile.AccessToken),
				RefreshToken: optionalStrPtr(profile.RefreshToken),
				IDToken:      optionalStrPtr(profile.IDToken),
				Scope:        optionalStrPtr(profile.Scope),
				CreatedAt:    now,
				UpdatedAt:    now,
			}); err != nil {
				return "", err
			}
			return linkUserID, nil
		}
		if err != nil {
			return "", err
		}
		at, rt, idt, sc, err := m.applyScopePreserver(ctx, provider, linkUserID, existing, profile)
		if err != nil {
			return "", err
		}
		extID := profile.AccountID
		if err := m.Store.UpdateAccountTokens(ctx, existing.ID, &extID, optionalStrPtr(at), optionalStrPtr(rt), optionalStrPtr(idt), optionalStrPtr(sc), now); err != nil {
			return "", err
		}
		return linkUserID, nil
	}

	// 2. Existing OAuth account by (provider, externalAccountID).
	if existing, err := m.Store.GetOAuthAccount(ctx, provider, profile.AccountID); err == nil && existing != nil {
		at, rt, idt, sc, err := m.applyScopePreserver(ctx, provider, existing.UserID, existing, profile)
		if err != nil {
			return "", err
		}
		if err := m.Store.UpdateAccountTokens(ctx, existing.ID, nil, optionalStrPtr(at), optionalStrPtr(rt), optionalStrPtr(idt), optionalStrPtr(sc), now); err != nil {
			return "", err
		}
		return existing.UserID, nil
	}

	// 3. Match existing user by normalized email when verified.
	email, emailOK := NormalizeEmail(profile.Email)
	if !emailOK {
		return "", errors.New("betterauth: oauth profile missing valid email")
	}
	if existingUser, err := m.Store.GetUserByEmail(ctx, email); err == nil && existingUser != nil {
		if err := m.Store.CreateAccount(ctx, &Account{
			ID:           newID("acc"),
			AccountID:    profile.AccountID,
			ProviderID:   provider,
			UserID:       existingUser.ID,
			AccessToken:  optionalStrPtr(profile.AccessToken),
			RefreshToken: optionalStrPtr(profile.RefreshToken),
			IDToken:      optionalStrPtr(profile.IDToken),
			Scope:        optionalStrPtr(profile.Scope),
			CreatedAt:    now,
			UpdatedAt:    now,
		}); err != nil {
			return "", err
		}
		if profile.EmailVerified && !existingUser.EmailVerified {
			verified := true
			_, _ = m.Store.UpdateUser(ctx, existingUser.ID, UpdateUserInput{EmailVerified: &verified, UpdatedAt: now})
		}
		return existingUser.ID, nil
	}

	// 4. Create brand-new user + OAuth account.
	if m.Cfg.DisableSignUp {
		return "", errSignupDisabled
	}
	name := strings.TrimSpace(profile.Name)
	if name == "" {
		name = strings.SplitN(email, "@", 2)[0]
	}
	var imgPtr *string
	if clean := SanitizeAvatarURL(profile.AvatarURL); clean != "" {
		imgPtr = &clean
	}
	var unamePtr, dispPtr *string
	if rawU := strings.TrimSpace(profile.Username); rawU != "" && isValidUsername(rawU) {
		normU := strings.ToLower(rawU)
		if _, err := m.Store.GetUserByUsername(ctx, normU); errors.Is(err, ErrNotFound) {
			unamePtr = &normU
			dispPtr = &rawU
		}
	}

	user := &User{
		ID:              newID("usr"),
		Name:            name,
		Email:           email,
		EmailVerified:   profile.EmailVerified,
		Image:           imgPtr,
		Username:        unamePtr,
		DisplayUsername: dispPtr,
		Role:            "user",
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := m.Store.CreateUser(ctx, user); err != nil {
		return "", err
	}
	if err := m.Store.CreateAccount(ctx, &Account{
		ID:           newID("acc"),
		AccountID:    profile.AccountID,
		ProviderID:   provider,
		UserID:       user.ID,
		AccessToken:  optionalStrPtr(profile.AccessToken),
		RefreshToken: optionalStrPtr(profile.RefreshToken),
		IDToken:      optionalStrPtr(profile.IDToken),
		Scope:        optionalStrPtr(profile.Scope),
		CreatedAt:    now,
		UpdatedAt:    now,
	}); err != nil {
		m.RollbackCreatedUser(ctx, user.ID, user.Email)
		return "", err
	}
	if m.Cfg.UserCreateAfter != nil {
		if err := m.Cfg.UserCreateAfter(ctx, user); err != nil {
			m.RollbackCreatedUser(ctx, user.ID, user.Email)
			return "", err
		}
	}
	return user.ID, nil
}

// --- API Keys Plugin (rf_ / zts_ / custom prefix) ---

func (m *Manager) handleAPIKeyCreate(w http.ResponseWriter, r *http.Request) {
	env := m.requireSession(w, r)
	if env == nil {
		return
	}
	var body struct {
		Name                string          `json:"name"`
		Prefix              string          `json:"prefix"`
		ExpiresIn           *int64          `json:"expiresIn"`
		RateLimitEnabled    *bool           `json:"rateLimitEnabled"`
		RateLimitTimeWindow *int64          `json:"rateLimitTimeWindow"`
		RateLimitMax        *int            `json:"rateLimitMax"`
		Metadata            json.RawMessage `json:"metadata"`
		Permissions         json.RawMessage `json:"permissions"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "NAME_REQUIRED", "API key name is required")
		return
	}
	prefix := strings.TrimSpace(body.Prefix)
	if prefix == "" {
		prefix = m.Cfg.DefaultAPIKeyPrefix
	}
	rawKey := prefix + randomHex(24)
	hashed := HashAPIKey(rawKey)
	start := rawKey
	if len(start) > len(prefix)+6 {
		start = start[:len(prefix)+6]
	}
	now := m.now()
	var exp *time.Time
	if body.ExpiresIn != nil && *body.ExpiresIn > 0 {
		t := now.Add(time.Duration(*body.ExpiresIn) * time.Second)
		exp = &t
	}
	rlEnabled := true
	if body.RateLimitEnabled != nil {
		rlEnabled = *body.RateLimitEnabled
	}
	rlWindow := m.Cfg.APIKeyDefaultRateLimitWindowMS
	if body.RateLimitTimeWindow != nil && *body.RateLimitTimeWindow > 0 {
		rlWindow = *body.RateLimitTimeWindow
	}
	rlMax := m.Cfg.APIKeyDefaultRateLimitMax
	if body.RateLimitMax != nil && *body.RateLimitMax > 0 {
		rlMax = *body.RateLimitMax
	}

	key := &APIKey{
		ID:                  newID("key"),
		Name:                name,
		Start:               start,
		Prefix:              prefix,
		KeyHash:             hashed,
		RawKey:              rawKey,
		UserID:              env.User.ID,
		Enabled:             true,
		RateLimitEnabled:    rlEnabled,
		RateLimitTimeWindow: rlWindow,
		RateLimitMax:        rlMax,
		ExpiresAt:           exp,
		Permissions:         body.Permissions,
		Metadata:            body.Metadata,
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	if err := m.Store.CreateAPIKey(r.Context(), key); err != nil {
		writeAuthErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, key)
}

func (m *Manager) handleAPIKeyList(w http.ResponseWriter, r *http.Request) {
	env := m.requireSession(w, r)
	if env == nil {
		return
	}
	keys, err := m.Store.ListAPIKeysByUser(r.Context(), env.User.ID)
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"apiKeys": keys})
}

func (m *Manager) handleAPIKeyGet(w http.ResponseWriter, r *http.Request) {
	env := m.requireSession(w, r)
	if env == nil {
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	key, err := m.Store.GetAPIKeyByID(r.Context(), env.User.ID, id)
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusNotFound, "API_KEY_NOT_FOUND", "API key not found")
		return
	}
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, key)
}

func (m *Manager) handleAPIKeyUpdate(w http.ResponseWriter, r *http.Request) {
	env := m.requireSession(w, r)
	if env == nil {
		return
	}
	var body struct {
		KeyID       string          `json:"keyId"`
		Name        *string         `json:"name"`
		Enabled     *bool           `json:"enabled"`
		ExpiresIn   *int64          `json:"expiresIn"`
		Metadata    json.RawMessage `json:"metadata"`
		Permissions json.RawMessage `json:"permissions"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	now := m.now()
	patch := UpdateAPIKeyInput{
		Name:        body.Name,
		Enabled:     body.Enabled,
		Metadata:    body.Metadata,
		Permissions: body.Permissions,
		UpdatedAt:   now,
	}
	if body.ExpiresIn != nil {
		if *body.ExpiresIn <= 0 {
			patch.ClearExpiresAt = true
		} else {
			t := now.Add(time.Duration(*body.ExpiresIn) * time.Second)
			patch.ExpiresAt = &t
		}
	}
	key, err := m.Store.UpdateAPIKey(r.Context(), env.User.ID, strings.TrimSpace(body.KeyID), patch)
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusNotFound, "API_KEY_NOT_FOUND", "API key not found")
		return
	}
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, key)
}

func (m *Manager) handleAPIKeyDelete(w http.ResponseWriter, r *http.Request) {
	env := m.requireSession(w, r)
	if env == nil {
		return
	}
	var body struct {
		KeyID string `json:"keyId"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	if err := m.Store.DeleteAPIKey(r.Context(), env.User.ID, strings.TrimSpace(body.KeyID)); errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusNotFound, "API_KEY_NOT_FOUND", "API key not found")
		return
	} else if err != nil {
		writeAuthErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func (m *Manager) handleAPIKeyVerify(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Key string `json:"key"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	rawKey := strings.TrimSpace(body.Key)
	if rawKey == "" {
		rawKey = m.extractAPIKey(r)
	}
	key, _, err := m.VerifyAPIKey(r.Context(), rawKey)
	if errors.Is(err, ErrAPIKeyRateLimited) {
		writeJSON(w, http.StatusOK, map[string]any{
			"valid": false,
			"error": map[string]string{"code": "RATE_LIMITED", "message": "API key rate limit exceeded"},
			"key":   nil,
		})
		return
	}
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	if key == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"valid": false,
			"error": map[string]string{"code": "INVALID_API_KEY", "message": "Invalid API key"},
			"key":   nil,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"valid": true,
		"error": nil,
		"key":   key,
	})
}

// --- Admin Plugin Endpoints ---

func (m *Manager) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	if m.requireAdminSession(w, r) == nil {
		return
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	offset := 0
	if raw := r.URL.Query().Get("offset"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			offset = n
		}
	}
	res, err := m.Store.ListUsers(r.Context(), ListUsersParams{
		Limit:         limit,
		Offset:        offset,
		SearchValue:   strings.TrimSpace(r.URL.Query().Get("searchValue")),
		SortBy:        strings.TrimSpace(r.URL.Query().Get("sortBy")),
		SortDirection: strings.TrimSpace(r.URL.Query().Get("sortDirection")),
	})
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (m *Manager) handleAdminImpersonateUser(w http.ResponseWriter, r *http.Request) {
	adminEnv := m.requireAdminSession(w, r)
	if adminEnv == nil {
		return
	}
	var body struct {
		UserID string `json:"userId"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	targetID := strings.TrimSpace(body.UserID)
	if targetID == "" {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "userId is required")
		return
	}
	if _, err := m.Store.GetUserByID(r.Context(), targetID); errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusNotFound, "USER_NOT_FOUND", "User not found")
		return
	} else if err != nil {
		writeAuthErr(w, err)
		return
	}

	adminID := adminEnv.User.ID
	impEnv, err := m.CreateSession(r.Context(), targetID, r, &adminID, m.Cfg.ImpersonationTTL)
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	if adminEnv.Session.Token != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     m.adminBackupCookieName(),
			Value:    SignCookieValue(adminEnv.Session.Token, m.Cfg.Secret),
			Path:     "/",
			HttpOnly: true,
			Secure:   m.isSecureRequest(r),
			SameSite: http.SameSiteLaxMode,
			MaxAge:   int(m.Cfg.ImpersonationTTL / time.Second),
		})
	}
	m.SetSessionCookie(w, r, impEnv.Session.Token, m.Cfg.ImpersonationTTL)
	writeJSON(w, http.StatusOK, impEnv)
}

func (m *Manager) handleAdminStopImpersonating(w http.ResponseWriter, r *http.Request) {
	env := m.requireSession(w, r)
	if env == nil {
		return
	}
	if env.Session.ImpersonatedBy == nil || *env.Session.ImpersonatedBy == "" {
		writeError(w, http.StatusBadRequest, "NOT_IMPERSONATING", "Current session is not impersonating a user")
		return
	}
	adminID := *env.Session.ImpersonatedBy
	_ = m.Store.DeleteSessionByToken(r.Context(), env.Session.Token)

	var restored *SessionEnvelope
	if adminTok, ok := ExtractSignedCookie(r, m.adminBackupCookieName(), m.Cfg.Secret); ok {
		if s, _, err := m.LookupSessionByToken(r.Context(), adminTok, true); err == nil && s != nil && s.User.ID == adminID {
			restored = s
		}
	}
	if restored == nil {
		adminUser, err := m.Store.GetUserByID(r.Context(), adminID)
		if err != nil || adminUser == nil || !m.isAdminRole(adminUser.Role) || adminUser.IsBannedAt(m.now()) {
			writeAuthErr(w, ErrForbidden)
			return
		}
		restored, err = m.CreateSession(r.Context(), adminUser.ID, r, nil)
		if err != nil {
			writeAuthErr(w, err)
			return
		}
	}

	// Expire admin backup cookie and restore session cookie.
	http.SetCookie(w, &http.Cookie{
		Name:     m.adminBackupCookieName(),
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   m.isSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
	})
	m.SetSessionCookie(w, r, restored.Session.Token)
	writeJSON(w, http.StatusOK, restored)
}

func (m *Manager) handleAdminBanUser(w http.ResponseWriter, r *http.Request) {
	adminEnv := m.requireAdminSession(w, r)
	if adminEnv == nil {
		return
	}
	var body struct {
		UserID       string `json:"userId"`
		BanReason    string `json:"banReason"`
		BanExpiresIn *int64 `json:"banExpiresIn"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	targetID := strings.TrimSpace(body.UserID)
	if targetID == "" {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "userId is required")
		return
	}
	if targetID == adminEnv.User.ID {
		writeError(w, http.StatusBadRequest, "CANNOT_BAN_SELF", "Cannot ban yourself")
		return
	}
	now := m.now()
	banned := true
	patch := UpdateUserInput{Banned: &banned, UpdatedAt: now}
	if reason := strings.TrimSpace(body.BanReason); reason != "" {
		patch.BanReason = &reason
	}
	if body.BanExpiresIn != nil && *body.BanExpiresIn > 0 {
		exp := now.Add(time.Duration(*body.BanExpiresIn) * time.Second)
		patch.BanExpires = &exp
	}
	u, err := m.Store.UpdateUser(r.Context(), targetID, patch)
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusNotFound, "USER_NOT_FOUND", "User not found")
		return
	}
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	_ = m.Store.DeleteUserSessions(r.Context(), targetID)
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (m *Manager) handleAdminUnbanUser(w http.ResponseWriter, r *http.Request) {
	if m.requireAdminSession(w, r) == nil {
		return
	}
	var body struct {
		UserID string `json:"userId"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	targetID := strings.TrimSpace(body.UserID)
	if targetID == "" {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "userId is required")
		return
	}
	banned := false
	u, err := m.Store.UpdateUser(r.Context(), targetID, UpdateUserInput{
		Banned:          &banned,
		ClearBanReason:  true,
		ClearBanExpires: true,
		UpdatedAt:       m.now(),
	})
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusNotFound, "USER_NOT_FOUND", "User not found")
		return
	}
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (m *Manager) handleAdminSetRole(w http.ResponseWriter, r *http.Request) {
	if m.requireAdminSession(w, r) == nil {
		return
	}
	var body struct {
		UserID string `json:"userId"`
		Role   string `json:"role"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	targetID := strings.TrimSpace(body.UserID)
	role := strings.ToLower(strings.TrimSpace(body.Role))
	if targetID == "" || !m.isAllowedRole(role) {
		writeError(w, http.StatusBadRequest, "INVALID_ROLE", fmt.Sprintf("Role must be one of: %s", strings.Join(m.Cfg.AllowedRoles, ", ")))
		return
	}
	u, err := m.Store.UpdateUser(r.Context(), targetID, UpdateUserInput{
		Role:      &role,
		UpdatedAt: m.now(),
	})
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusNotFound, "USER_NOT_FOUND", "User not found")
		return
	}
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (m *Manager) handleAdminRevokeUserSessions(w http.ResponseWriter, r *http.Request) {
	if m.requireAdminSession(w, r) == nil {
		return
	}
	var body struct {
		UserID string `json:"userId"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	if strings.TrimSpace(body.UserID) == "" {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "userId is required")
		return
	}
	if err := m.Store.DeleteUserSessions(r.Context(), strings.TrimSpace(body.UserID)); err != nil {
		writeAuthErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func (m *Manager) handleAdminRemoveUser(w http.ResponseWriter, r *http.Request) {
	adminEnv := m.requireAdminSession(w, r)
	if adminEnv == nil {
		return
	}
	var body struct {
		UserID string `json:"userId"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeAuthErr(w, err)
		return
	}
	targetID := strings.TrimSpace(body.UserID)
	if targetID == "" {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "userId is required")
		return
	}
	if targetID == adminEnv.User.ID {
		writeError(w, http.StatusBadRequest, "CANNOT_DELETE_SELF", "Cannot delete yourself")
		return
	}
	u, err := m.Store.GetUserByID(r.Context(), targetID)
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusNotFound, "USER_NOT_FOUND", "User not found")
		return
	}
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	if err := m.deleteUserRecords(r.Context(), u.ID, u.Email); err != nil {
		writeAuthErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}
