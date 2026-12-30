package handler

import (
	"errors"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/adminauth"
	"tukuyomi/internal/adminguard"
	"tukuyomi/internal/config"
	"tukuyomi/internal/middleware"
)

const (
	// maxAdminAuthRequestBodyBytes bounds the bodies of the sign-in, the MFA
	// check and the signed-in password checks, which carry an identifier, a
	// password or a code.
	maxAdminAuthRequestBodyBytes = 8 * 1024

	// An argon2id password check uses 64 MiB and about a tenth of a second
	// of a core, so only a few run at once. A rejected check fails the
	// operator's attempt, so the others wait in a short queue instead (the
	// shape of the app deploy baseline upload limit in
	// internal/center/enrollment.go).
	MaxConcurrentAdminPasswordChecks = 2
	MaxQueuedAdminPasswordChecks     = 8
	AdminPasswordCheckQueueTimeout   = 5 * time.Second
)

var (
	// adminPasswordCheckRejectedTotal counts sign-ins and signed-in password
	// checks rejected because the argon2id checks were at their limit.
	adminPasswordCheckRejectedTotal atomic.Uint64
	// lastAdminPasswordCheckWarning holds the UnixNano time of the last
	// rejection warning, so a flood logs at most once a minute.
	lastAdminPasswordCheckWarning atomic.Int64
)

func newAdminPasswordCheckGuard(name string) *middleware.ConcurrencyGuard {
	return middleware.NewQueuedConcurrencyGuard(MaxConcurrentAdminPasswordChecks, MaxQueuedAdminPasswordChecks, AdminPasswordCheckQueueTimeout, name)
}

// NewAdminPasswordCheckGuard limits the argon2id checks of signed-in
// operators (current password, password change). The sign-in has its own
// guard, so a sign-in flood does not also stop password changes.
func NewAdminPasswordCheckGuard() *middleware.ConcurrencyGuard {
	return newAdminPasswordCheckGuard("admin_password_check")
}

// AdminPasswordCheckLimit holds a slot of guard while the handler runs, for
// routes that check a password with argon2id, and bounds their bodies.
func AdminPasswordCheckLimit(guard *middleware.ConcurrencyGuard) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAdminAuthRequestBodyBytes)
		if !acquireAdminPasswordCheck(c, guard) {
			return
		}
		defer guard.Release()
		c.Next()
	}
}

// acquireAdminPasswordCheck takes a slot of guard as the public proxy surface
// takes its slot: a request that already waited in the global queue does not
// wait again, and a rejection reports the whole wait.
func acquireAdminPasswordCheck(c *gin.Context, guard *middleware.ConcurrencyGuard) bool {
	alreadyQueued := middleware.RequestAlreadyQueued(c.Request.Context())
	var result middleware.ConcurrencyAcquireResult
	if alreadyQueued {
		result = guard.AcquireContextNoQueue(c.Request.Context())
	} else {
		result = guard.AcquireContext(c.Request.Context())
	}
	if !result.Allowed {
		if alreadyQueued {
			result = middleware.MergeRequestQueueResult(c.Request.Context(), result)
		}
		adminPasswordCheckRejectedTotal.Add(1)
		logRejectedAdminPasswordCheck(c.Request.RemoteAddr, guard.Name())
		guard.RejectWithResult(c, result)
		return false
	}
	guard.AnnotateQueuedResponse(c, result)
	return true
}

// logRejectedAdminPasswordCheck logs the peer of a rejected password check
// at most once a minute, as logRejectedRequestHeaders does.
func logRejectedAdminPasswordCheck(remoteAddr string, scope string) {
	now := time.Now().UnixNano()
	prev := lastAdminPasswordCheckWarning.Load()
	if now-prev < int64(time.Minute) || !lastAdminPasswordCheckWarning.CompareAndSwap(prev, now) {
		return
	}
	peer := strings.TrimSpace(remoteAddr)
	if host, _, err := net.SplitHostPort(peer); err == nil {
		peer = host
	}
	log.Printf("[ADMIN][PASSWORD_CHECK][WARN] rejected a request from %s: %d password checks are running and %d waiting (scope=%s, 503)", peer, MaxConcurrentAdminPasswordChecks, MaxQueuedAdminPasswordChecks, scope)
}

type adminLoginRequest struct {
	Username   string `json:"username"`
	Email      string `json:"email"`
	Identifier string `json:"identifier"`
	Password   string `json:"password"`
}

const adminAuthCookieNamesContextKey = "tukuyomi.admin_auth_cookie_names"

func RegisterAdminAuthRoutes(r *gin.Engine) {
	RegisterAdminAuthRoutesAt(r, config.APIBasePath)
}

func RegisterAdminAuthRoutesAt(r *gin.Engine, apiBasePath string) {
	RegisterAdminAuthRoutesAtWithCookieNames(r, apiBasePath, adminauth.DefaultCookieNames())
}

func RegisterAdminAuthRoutesAtWithCookieNames(r *gin.Engine, apiBasePath string, cookieNames adminauth.CookieNames) {
	registerAdminAuthRoutesAtWithCookieNames(r, apiBasePath, cookieNames, true, newAdminPasswordCheckGuard("admin_login"))
}

func RegisterRequiredAdminAuthRoutesAtWithCookieNames(r *gin.Engine, apiBasePath string, cookieNames adminauth.CookieNames) {
	registerAdminAuthRoutesAtWithCookieNames(r, apiBasePath, cookieNames, false, newAdminPasswordCheckGuard("admin_login"))
}

// registerAdminAuthRoutesAtWithCookieNames registers the sign-in routes;
// loginChecks limits the argon2id checks of the sign-in.
func registerAdminAuthRoutesAtWithCookieNames(r *gin.Engine, apiBasePath string, cookieNames adminauth.CookieNames, allowDisabled bool, loginChecks *middleware.ConcurrencyGuard) {
	if r == nil {
		return
	}
	cookieNames = cookieNames.Normalized()

	api := r.Group(
		normalizeAdminAuthAPIBasePath(apiBasePath),
		AdminAccessMiddleware("api"),
		AdminRateLimitMiddleware(),
		AdminAuthCookieNamesMiddleware(cookieNames),
	)
	api.GET("/auth/session", func(c *gin.Context) {
		getAdminSession(c, cookieNames, allowDisabled)
	})
	api.POST("/auth/login", func(c *gin.Context) {
		postAdminLogin(c, cookieNames, allowDisabled, loginChecks)
	})
	api.POST("/auth/mfa/verify", func(c *gin.Context) {
		postAdminMFAVerify(c, cookieNames)
	})
	api.POST("/auth/logout", func(c *gin.Context) {
		postAdminLogout(c, cookieNames, allowDisabled)
	})
}

func AdminAuthCookieNamesMiddleware(cookieNames adminauth.CookieNames) gin.HandlerFunc {
	cookieNames = cookieNames.Normalized()
	return func(c *gin.Context) {
		c.Set(adminAuthCookieNamesContextKey, cookieNames)
		c.Next()
	}
}

func normalizeAdminAuthAPIBasePath(apiBasePath string) string {
	apiBasePath = strings.TrimSpace(apiBasePath)
	if apiBasePath == "" {
		apiBasePath = config.APIBasePath
	}
	if apiBasePath == "" {
		return "/tukuyomi-api"
	}
	if !strings.HasPrefix(apiBasePath, "/") {
		apiBasePath = "/" + apiBasePath
	}
	apiBasePath = strings.TrimRight(apiBasePath, "/")
	if apiBasePath == "" {
		return "/tukuyomi-api"
	}
	return apiBasePath
}

func GetAdminSessionHandler(c *gin.Context) {
	getAdminSession(c, adminauth.DefaultCookieNames(), true)
}

func getAdminSession(c *gin.Context, cookieNames adminauth.CookieNames, allowDisabled bool) {
	cookieNames = cookieNames.Normalized()
	if allowDisabled && config.APIAuthDisable {
		c.JSON(http.StatusOK, gin.H{
			"authenticated":    true,
			"mode":             "disabled",
			"csrf_cookie_name": cookieNames.CSRF,
			"csrf_header_name": adminauth.CSRFHeaderName,
		})
		return
	}

	if store := getLogsStatsStore(); store != nil {
		if token, presented := adminSessionTokenFromRequestWithCookieNames(c.Request, cookieNames); presented {
			dbSession, dbOK, dbErr := store.loadAdminSession(token, time.Now().UTC())
			if dbErr != nil {
				clearAdminAuthCookiesWithNames(c, cookieNames)
				c.JSON(http.StatusOK, gin.H{
					"authenticated":    false,
					"mode":             "none",
					"csrf_cookie_name": cookieNames.CSRF,
					"csrf_header_name": adminauth.CSRFHeaderName,
				})
				return
			}
			if dbOK {
				csrfToken, err := store.ensureAdminSessionCSRFCookieWithNames(c, dbSession, time.Now().UTC(), cookieNames)
				if err != nil {
					c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to refresh admin session"})
					return
				}
				c.JSON(http.StatusOK, adminSessionResponseWithCookieNames(dbSession, csrfToken, c, cookieNames))
				return
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"authenticated":    false,
		"mode":             "none",
		"csrf_cookie_name": cookieNames.CSRF,
		"csrf_header_name": adminauth.CSRFHeaderName,
	})
}

func postAdminLogin(c *gin.Context, cookieNames adminauth.CookieNames, allowDisabled bool, passwordChecks *middleware.ConcurrencyGuard) {
	cookieNames = cookieNames.Normalized()
	if allowDisabled && config.APIAuthDisable {
		c.JSON(http.StatusOK, gin.H{
			"ok":               true,
			"authenticated":    true,
			"mode":             "disabled",
			"csrf_cookie_name": cookieNames.CSRF,
			"csrf_header_name": adminauth.CSRFHeaderName,
		})
		return
	}

	var req adminLoginRequest
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAdminAuthRequestBodyBytes)
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid login payload"})
		return
	}

	if strings.TrimSpace(req.Password) == "" || adminLoginIdentifier(req) == "" {
		clearAdminAuthCookiesWithNames(c, cookieNames)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid credentials"})
		return
	}
	postAdminPasswordLoginWithCookieNames(c, req, cookieNames, passwordChecks)
}

func PostAdminLogoutHandler(c *gin.Context) {
	postAdminLogout(c, adminauth.DefaultCookieNames(), true)
}

func postAdminLogout(c *gin.Context, cookieNames adminauth.CookieNames, allowDisabled bool) {
	cookieNames = cookieNames.Normalized()
	if !allowDisabled || !config.APIAuthDisable {
		if store := getLogsStatsStore(); store != nil {
			if token, presented := adminSessionTokenFromRequestWithCookieNames(c.Request, cookieNames); presented {
				session, ok, err := store.authenticateAdminSessionRequestWithCookieNames(c.Request, token, time.Now().UTC(), cookieNames)
				if err != nil {
					c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
					return
				}
				if ok {
					if err := store.revokeAdminSession(token, time.Now().UTC()); err != nil {
						c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to revoke admin session"})
						return
					}
					_ = session
					clearAdminAuthCookiesWithNames(c, cookieNames)
					c.JSON(http.StatusOK, gin.H{"ok": true})
					return
				}
			}
		}
	}
	clearAdminAuthCookiesWithNames(c, cookieNames)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func postAdminPasswordLoginWithCookieNames(c *gin.Context, req adminLoginRequest, cookieNames adminauth.CookieNames, passwordChecks *middleware.ConcurrencyGuard) {
	cookieNames = cookieNames.Normalized()
	identifier := adminLoginIdentifier(req)
	if identifier == "" || strings.TrimSpace(req.Password) == "" {
		clearAdminAuthCookiesWithNames(c, cookieNames)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid credentials"})
		return
	}
	store := getLogsStatsStore()
	if store == nil {
		clearAdminAuthCookiesWithNames(c, cookieNames)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid credentials"})
		return
	}
	now := time.Now().UTC()
	attemptName := adminauth.NormalizeAdminIdentifier(identifier)
	if until := adminguard.PasswordLockedUntil(c.Request, attemptName, now); !until.IsZero() {
		clearAdminAuthCookiesWithNames(c, cookieNames)
		writeAdminPasswordLocked(c, until, now)
		return
	}
	// The slot is taken after the body is read, so a client that sends its
	// body slowly does not hold it.
	if !acquireAdminPasswordCheck(c, passwordChecks) {
		return
	}
	last, allowed := reserveAdminPasswordAttempt(c, attemptName, now)
	if !allowed {
		passwordChecks.Release()
		return
	}
	principal, ok, err := func() (adminauth.Principal, bool, error) {
		defer passwordChecks.Release()
		return store.authenticateAdminPassword(identifier, req.Password, now)
	}()
	if last && !ok && !adminguard.PasswordLockedUntil(c.Request, attemptName, now).IsZero() {
		user, _, _ := store.loadAdminUserForLogin(attemptName)
		recordAdminPasswordLocked(c, store, user, string(adminauth.AuthKindSession), "", now)
	}
	if err != nil {
		clearAdminAuthCookiesWithNames(c, cookieNames)
		if errors.Is(err, errAdminAuthDisabledUser) || errors.Is(err, adminauth.ErrInvalidPassword) || errors.Is(err, adminauth.ErrInvalidPasswordHash) || errors.Is(err, adminauth.ErrUnsupportedPasswordHash) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid credentials"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to authenticate admin user"})
		return
	}
	if !ok {
		clearAdminAuthCookiesWithNames(c, cookieNames)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid credentials"})
		return
	}
	adminguard.ClearPasswordAttempts(c.Request, attemptName)
	mfaEnabled, err := store.adminMFAEnabled(principal.UserID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load admin mfa status"})
		return
	}
	if mfaEnabled {
		challengeToken, expiresAt, err := store.createAdminMFAChallenge(principal.UserID, c.ClientIP(), c.Request.UserAgent(), now)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to issue admin mfa challenge"})
			return
		}
		clearAdminAuthCookiesWithNames(c, cookieNames)
		c.JSON(http.StatusOK, gin.H{
			"ok":                true,
			"authenticated":     false,
			"mode":              "mfa_required",
			"mfa_required":      true,
			"challenge_token":   challengeToken,
			"expires_at":        expiresAt.Format(time.RFC3339),
			"csrf_cookie_name":  cookieNames.CSRF,
			"csrf_header_name":  adminauth.CSRFHeaderName,
			"session_cookie":    cookieNames.Session,
			"same_origin_only":  true,
			"cookie_secure_now": requestIsHTTPS(c),
		})
		return
	}
	sessionToken, csrfToken, expiresAt, sessionID, err := store.createAdminSession(principal, config.CurrentCenterSessionSettings().AdminSessionTTL, now)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to issue admin session"})
		return
	}
	principal.CredentialID = formatAdminCredentialID(sessionID)
	adminauth.SetCookiesWithNames(c.Writer, cookieNames, sessionToken, csrfToken, expiresAt, requestIsHTTPS(c))
	recordAdminAuthAuditBestEffort(store, adminAuthAuditEventSignedIn, adminUserRecord{UserID: principal.UserID, Username: principal.Username}, string(adminauth.AuthKindSession), principal.CredentialID, true, c.ClientIP(), c.Request.UserAgent(), nil, now)
	c.JSON(http.StatusOK, adminLoginSessionResponse(principal, expiresAt, cookieNames, c, nil))
}

// reserveAdminPasswordAttempt counts a password check for name and the client
// address, or answers a locked pair.
func reserveAdminPasswordAttempt(c *gin.Context, name string, now time.Time) (last, allowed bool) {
	lockedUntil, last := adminguard.ReservePasswordAttempt(c.Request, name, now)
	if !lockedUntil.IsZero() {
		writeAdminPasswordLocked(c, lockedUntil, now)
		return false, false
	}
	if last {
		log.Printf("[ADMIN][PASSWORD_CHECK][WARN] %d password attempts in a row from %s for one user name: unless the last one is correct, passwords for it are refused from there for %s", adminguard.PasswordMaxFailedAttempts, adminguard.ClientIP(c.Request), adminguard.PasswordLockDuration)
	}
	return last, true
}

func writeAdminPasswordLocked(c *gin.Context, until time.Time, now time.Time) {
	setAdminRetryAfter(c, until, now)
	c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many failed password attempts; try again later"})
}

func setAdminRetryAfter(c *gin.Context, until time.Time, now time.Time) {
	retryAfter := int((until.Sub(now) + time.Second - 1) / time.Second)
	if retryAfter < 1 {
		retryAfter = 1
	}
	c.Header("Retry-After", strconv.Itoa(retryAfter))
}

func adminLoginIdentifier(req adminLoginRequest) string {
	for _, value := range []string{req.Identifier, req.Username, req.Email} {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func adminSessionResponse(session adminSessionRecord, csrfToken string, c *gin.Context) gin.H {
	return adminSessionResponseWithCookieNames(session, csrfToken, c, adminauth.DefaultCookieNames())
}

func adminSessionResponseWithCookieNames(session adminSessionRecord, csrfToken string, c *gin.Context, cookieNames adminauth.CookieNames) gin.H {
	cookieNames = cookieNames.Normalized()
	resp := gin.H{
		"authenticated":        true,
		"mode":                 "session",
		"expires_at":           session.ExpiresAt.Format(time.RFC3339),
		"csrf_cookie_name":     cookieNames.CSRF,
		"csrf_header_name":     adminauth.CSRFHeaderName,
		"session_cookie":       cookieNames.Session,
		"session_ttl_secs":     int(time.Until(session.ExpiresAt).Seconds()),
		"same_origin_only":     true,
		"cookie_secure_now":    requestIsHTTPS(c),
		"must_change_password": session.Principal.MustChangePassword,
		"user": gin.H{
			"user_id":              session.Principal.UserID,
			"username":             session.Principal.Username,
			"role":                 session.Principal.Role,
			"must_change_password": session.Principal.MustChangePassword,
		},
	}
	if csrfToken != "" {
		resp["csrf_token_present"] = true
	}
	return resp
}

func adminLoginSessionResponse(principal adminauth.Principal, expiresAt time.Time, cookieNames adminauth.CookieNames, c *gin.Context, extra gin.H) gin.H {
	cookieNames = cookieNames.Normalized()
	resp := gin.H{
		"ok":                   true,
		"authenticated":        true,
		"mode":                 "session",
		"expires_at":           expiresAt.Format(time.RFC3339),
		"csrf_cookie_name":     cookieNames.CSRF,
		"csrf_header_name":     adminauth.CSRFHeaderName,
		"session_cookie":       cookieNames.Session,
		"session_ttl_secs":     int(time.Until(expiresAt).Seconds()),
		"same_origin_only":     true,
		"cookie_secure_now":    requestIsHTTPS(c),
		"csrf_token_present":   true,
		"must_change_password": principal.MustChangePassword,
		"user": gin.H{
			"user_id":              principal.UserID,
			"username":             principal.Username,
			"role":                 principal.Role,
			"must_change_password": principal.MustChangePassword,
		},
	}
	for key, value := range extra {
		resp[key] = value
	}
	return resp
}

func formatAdminCredentialID(id int64) string {
	return strconv.FormatInt(id, 10)
}

func clearAdminAuthCookies(c *gin.Context) {
	clearAdminAuthCookiesWithNames(c, currentAdminAuthCookieNames(c))
}

func clearAdminAuthCookiesWithNames(c *gin.Context, cookieNames adminauth.CookieNames) {
	if c == nil {
		return
	}
	adminauth.ClearCookiesWithNames(c.Writer, cookieNames, requestIsHTTPS(c))
}

func currentAdminAuthCookieNames(c *gin.Context) adminauth.CookieNames {
	if c == nil {
		return adminauth.DefaultCookieNames()
	}
	value, ok := c.Get(adminAuthCookieNamesContextKey)
	if !ok {
		return adminauth.DefaultCookieNames()
	}
	cookieNames, ok := value.(adminauth.CookieNames)
	if !ok {
		return adminauth.DefaultCookieNames()
	}
	return cookieNames.Normalized()
}

func requestIsHTTPS(c *gin.Context) bool {
	if c == nil || c.Request == nil {
		return false
	}
	if c.Request.TLS != nil {
		return true
	}
	if !trustedAdminForwardedHeaders(c.Request) {
		return false
	}

	if proto := normalizeForwardedProto(c.GetHeader("X-Forwarded-Proto")); proto == "https" {
		return true
	}
	if proto := normalizeForwardedProto(c.GetHeader("Forwarded")); proto == "https" {
		return true
	}
	return false
}

func trustedAdminForwardedHeaders(r *http.Request) bool {
	return adminguard.TrustedForwardedHeaders(r)
}

func normalizeForwardedProto(raw string) string {
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "=") {
			for _, token := range strings.Split(part, ";") {
				key, value, ok := strings.Cut(strings.TrimSpace(token), "=")
				if !ok {
					continue
				}
				if strings.EqualFold(strings.TrimSpace(key), "proto") {
					return strings.ToLower(strings.Trim(strings.TrimSpace(value), `"`))
				}
			}
			continue
		}
		return strings.ToLower(part)
	}
	return ""
}
