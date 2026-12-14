// Package logtobff 提供直接接入 Logto 的 OIDC 和业务浏览器会话，不依赖旧 Account resolver。
package logtobff

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/JUXON-AI/jxpkg/identity"
	"github.com/JUXON-AI/jxpkg/logs"
	"github.com/JUXON-AI/jxpkg/requestid"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

var _opaquePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
var _orgPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

const _authenticationTimeout = 20 * time.Second

type principalKey struct{}

// Config 由应用启动时显式提供；密钥不得返回浏览器或写入日志。
type Config struct {
	// KeepSessionUntilAbsoluteExpiry skips the shorter idle deadline while retaining
	// the seven-day limit and online identity verification.
	KeepSessionUntilAbsoluteExpiry bool `json:"-"`
	// GlobalReadFastPath opts global BFF routes into bounded, read-only session snapshots.
	GlobalReadFastPath bool `json:"-"`
	// RequireLiveProfileProjection lets resource-mode routes use Logto's live
	// organization identity response with its grant-filtered display profile.
	// Enable it only when the configured Logto supports include_profile.
	RequireLiveProfileProjection bool `json:"-"`
	// Endpoint 是启动登记的 Logto origin，发行者固定为其 /oidc。
	Endpoint string `json:"endpoint"`
	// Origin 是浏览器的固定产品 origin，用于 Host、CSRF 和回调校验。
	Origin string `json:"origin"`
	// ClientID 标识本产品的传统 Web 应用。
	ClientID string `json:"clientId"`
	// ClientSecret 仅供服务器调用身份服务，不得传给浏览器。
	ClientSecret string `json:"clientSecret"`
	// APIResource 非空时验证组织资源 Token；为空时只提供 App 准入身份，不发布部门或角色权限。
	APIResource string `json:"apiResource"`
	// Scopes 请求 OIDC 资料及可选资源 scope，本参数本身不授予业务权限。
	Scopes []string `json:"scopes"`
	// CookieName 是本产品独立的 Host-only 会话 Cookie 名。
	CookieName string `json:"cookieName"`
	// Namespace 隔离本产品的 Redis 短期认证数据。
	Namespace string `json:"namespace"`
	// RedisAddress 来自启动配置，不接受请求覆盖。
	RedisAddress string `json:"redisAddress"`
	// RedisUsername 是可选的 Redis ACL 用户名；空值使用默认用户。
	RedisUsername string `json:"redisUsername,omitempty"`
	// RedisPassword 仅用于会话 Redis 连接，不得写入日志。
	RedisPassword string `json:"redisPassword"`
	// RedisDB 是会话数据的逻辑库编号，缺省为 0。
	RedisDB int `json:"redisDB,omitempty"`
	// SessionKey 是 32 字节 base64url 会话加密密钥。
	SessionKey string `json:"sessionKey"`
	// AllowLocalHTTP 仅在 local 环境允许环回 HTTP，应用 Origin 还可使用私有 IP。
	AllowLocalHTTP bool `json:"allowLocalHttp"`
	// Environment 为 local 时才允许启用 AllowLocalHTTP。
	Environment string `json:"environment"`
}

// Principal 是本次请求在线确认的身份快照；资源模式另行验证组织 API Token。
type Principal struct {
	// Issuer 来自经过验证的固定发行者。
	Issuer string `json:"issuer"`
	// UserID 是签名 Token 中的全局用户标识。
	UserID string `json:"user_id"`
	// OrganizationID 是已确认有效且获准进入此 App 的组织身份。
	OrganizationID string `json:"organization_id"`
	// OrganizationIDs 是本次在线校验确认该账号可进入当前应用的组织集合。
	// 仅在服务端使用，其他组织的业务权限仍需单独校验。
	OrganizationIDs []string `json:"-"`
	// Username 是已验证在线资料中的用户名；缺失时使用资料姓名。
	Username string `json:"username,omitempty"`
	// OrganizationName 是当前已验证组织行中的公司名。
	OrganizationName string `json:"organization_name,omitempty"`
	// OrganizationRevision binds operations to the identity snapshot rendered by the caller.
	OrganizationRevision string `json:"organization_revision"`
	// DepartmentIDs 是组织资源 Token 发布的部门范围；纯会话准入模式不提供此字段。
	DepartmentIDs []string `json:"department_ids"`
	// PrimaryDepartmentID 是资源模式组织 Token 发布的可选主部门。
	PrimaryDepartmentID *string `json:"primary_department_id"`
	// Permissions 是组织资源 Token 的权限；纯会话准入模式始终为空。
	Permissions []string `json:"permissions"`
	// ExpiresAt 是身份快照的到期秒；纯会话模式使用 Session 到期，资源模式使用 Token 到期。
	ExpiresAt int64 `json:"expires_at"`
}

// FromContext 仅从本包发布的请求上下文读取可信主体，不能使用客户端 JSON 代替。
func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	if !ok || p.UserID == "" || p.OrganizationID == "" || p.ExpiresAt <= time.Now().Unix() {
		return Principal{}, false
	}
	p.Permissions = slices.Clone(p.Permissions)
	p.OrganizationIDs = slices.Clone(p.OrganizationIDs)
	p.DepartmentIDs = slices.Clone(p.DepartmentIDs)
	if p.PrimaryDepartmentID != nil {
		primary := *p.PrimaryDepartmentID
		p.PrimaryDepartmentID = &primary
	}
	return p, true
}

type signatureVerifier interface {
	VerifySignature(context.Context, string) ([]byte, error)
}

// Runtime 管理产品的会话命名空间和 OIDC 客户端。只有 New 创建的 Redis 连接由它关闭。
type Runtime struct {
	globalAuthority GlobalAuthority
	config          Config
	verifier        *oidc.IDTokenVerifier
	keys            signatureVerifier
	http            *http.Client
	transport       *http.Transport
	store           *store
	ownsRedis       bool
}

type boundedTransport struct {
	base   http.RoundTripper
	origin string
}

func (t boundedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme+"://"+r.URL.Host != t.origin {
		return nil, errors.New("unregistered identity endpoint")
	}
	clone := r.Clone(r.Context())
	if id := requestid.FromContext(r.Context()); id != "" {
		clone.Header.Set("X-Request-Id", id)
	}
	response, err := t.base.RoundTrip(clone)
	if err == nil {
		response.Body = http.MaxBytesReader(nil, response.Body, 1<<20)
	}
	return response, err
}

type originTarget uint8

const (
	_issuerEndpoint originTarget = iota
	_browserOrigin
)

func validOrigin(raw string, local bool, target originTarget) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.String() != raw {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if !local || u.Scheme != "http" {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	if u.Hostname() == "localhost" || ip.IsLoopback() {
		return true
	}
	// 私有地址只用于本地浏览器回调，不放宽发送客户端凭据的身份服务地址。
	if target != _browserOrigin || !ip.IsPrivate() || u.ForceQuery {
		return false
	}
	hostPort := u.Host
	if u.Port() == "" {
		hostPort += ":80"
	}
	address, err := netip.ParseAddrPort(hostPort)
	// 浏览器会省略默认端口并规范化 IP 和端口，配置必须能与 Host 和 Origin 精确匹配。
	return err == nil && address.Port() != 0 && u.Port() != "80" &&
		!address.Addr().Is4In6() && address.String() == hostPort
}

// New 验证固定配置并连接身份服务和 Redis；调用者负责 Close，无导入期副作用。
func New(ctx context.Context, cfg Config) (*Runtime, error) {
	redisClient, err := NewRedisClient(cfg)
	if err != nil {
		return nil, err
	}
	runtime, err := NewWithRedis(ctx, cfg, redisClient)
	if err != nil {
		return nil, errors.Join(err, redisClient.Close())
	}
	runtime.ownsRedis = true
	return runtime, nil
}

// NewWithRedis 使用应用初始化的会话 Redis 客户端；应用负责关闭该客户端。
func NewWithRedis(ctx context.Context, cfg Config, redisClient *redis.Client) (*Runtime, error) {
	if redisClient == nil {
		return nil, errors.New("session Redis client is required")
	}
	opts := redisClient.Options()
	if opts == nil || opts.Addr != cfg.RedisAddress || opts.Username != cfg.RedisUsername || opts.Password != cfg.RedisPassword || opts.DB != cfg.RedisDB ||
		cfg.RedisDB < 0 || (cfg.RedisUsername != "" && cfg.RedisPassword == "") {
		return nil, errors.New("session Redis client does not match configuration")
	}
	cfg.Scopes = slices.Clone(cfg.Scopes)
	local := cfg.Environment == "local" && cfg.AllowLocalHTTP
	if (cfg.AllowLocalHTTP && !local) ||
		!validOrigin(cfg.Endpoint, local, _issuerEndpoint) || !validOrigin(cfg.Origin, local, _browserOrigin) ||
		cfg.ClientID == "" || cfg.ClientSecret == "" || len(cfg.Scopes) == 0 ||
		!_orgPattern.MatchString(cfg.Namespace) || !_orgPattern.MatchString(cfg.CookieName) ||
		(strings.HasPrefix(cfg.CookieName, "__Host-") || strings.HasPrefix(cfg.CookieName, "__Secure-")) && !strings.HasPrefix(cfg.Origin, "https:") ||
		cfg.RedisAddress == "" {
		return nil, errors.New("invalid Logto BFF configuration")
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok || base == nil {
		base = &http.Transport{
			Proxy: http.ProxyFromEnvironment, DialContext: (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2: true, TLSHandshakeTimeout: 10 * time.Second, ExpectContinueTimeout: time.Second,
		}
	}
	transport := base.Clone()
	transport.MaxIdleConns, transport.MaxIdleConnsPerHost, transport.IdleConnTimeout = 256, 128, 90*time.Second
	ready := false
	defer func() {
		if !ready {
			transport.CloseIdleConnections()
		}
	}()
	client := &http.Client{Timeout: 10 * time.Second, Transport: &discoveryTransport{base: boundedTransport{transport, cfg.Endpoint}, endpoint: cfg.Endpoint + "/oidc/.well-known/openid-configuration"}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	discovery, cancel := context.WithTimeout(oidc.ClientContext(ctx, client), 10*time.Second)
	defer cancel()
	provider, err := oidc.NewProvider(discovery, cfg.Endpoint+"/oidc")
	if err != nil {
		return nil, errors.New("Logto discovery unavailable")
	}
	var metadata struct {
		JWKS string `json:"jwks_uri"`
	}
	if provider.Claims(&metadata) != nil || !strings.HasPrefix(metadata.JWKS, cfg.Endpoint+"/") || !strings.HasPrefix(provider.Endpoint().AuthURL, cfg.Endpoint+"/") || !strings.HasPrefix(provider.Endpoint().TokenURL, cfg.Endpoint+"/") {
		return nil, errors.New("Logto discovery invalid")
	}
	storage, err := newStore(cfg, redisClient)
	if err != nil {
		return nil, errors.New("session storage configuration invalid")
	}
	if storage.db.Ping(discovery).Err() != nil {
		return nil, errors.New("session store unavailable")
	}

	ready = true
	return &Runtime{config: cfg, http: client, transport: transport, verifier: provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}), keys: oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), client), metadata.JWKS), store: storage}, nil
}

// Close 关闭待复用的身份 HTTP 连接及 New 创建的 Redis 客户端；注入的 Redis 由应用负责关闭。
func (a *Runtime) Close() error {
	if a.transport != nil {
		a.transport.CloseIdleConnections()
	}
	if !a.ownsRedis {
		return nil
	}
	return a.store.db.Close()
}

// Handler 提供固定 /auth 路由；GET session 只报告当前状态，可信的 POST
// session 才滑动 idle，登录后仅返回经过校验的本站路径。
func (a *Runtime) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/login", a.login)
	mux.HandleFunc("GET /auth/auto-login", a.autoLogin)
	mux.HandleFunc("GET /auth/callback", a.callback)
	switch {
	case a.globalAuthority == nil:
		mux.HandleFunc("GET /auth/session", a.withReadSession(a.sessionView))
		mux.HandleFunc("POST /auth/session", a.withSession(a.renewSession))
		mux.HandleFunc("GET /auth/switch-organization", a.login)
	case a.config.GlobalReadFastPath:
		mux.HandleFunc("GET /auth/session", a.globalFastSessionView)
		mux.HandleFunc("POST /auth/session", a.globalFastRenew)
	default:
		mux.HandleFunc("GET /auth/session", a.withSession(a.sessionView))
		mux.HandleFunc("POST /auth/session", a.withSession(a.renewSession))
	}
	mux.HandleFunc("POST /auth/logout", a.withSession(a.logout))
	if a.globalAuthority == nil {
		mux.HandleFunc("GET /auth/account-center", a.withSession(a.accountCenter))
		mux.HandleFunc("GET /auth/change-password", a.withReadSession(a.changePassword))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !a.validHost(r) {
			fail(w, r, 403, "host_rejected")
			return
		}
		if len(r.Header.Values("Authorization")) != 0 {
			fail(w, r, 400, "cookie_mode_rejects_bearer")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), _authenticationTimeout)
		defer cancel()
		mux.ServeHTTP(w, r.WithContext(ctx))
	})
}
func (a *Runtime) validHost(r *http.Request) bool {
	u, _ := url.Parse(a.config.Origin)
	return r.Host == u.Host
}
func (a *Runtime) setCookie(w http.ResponseWriter, name, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: strings.HasPrefix(a.config.Origin, "https:"), SameSite: http.SameSiteLaxMode, MaxAge: age})
}
func reply(w http.ResponseWriter, r *http.Request, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if json.NewEncoder(w).Encode(data) != nil {
		logs.WarnContext(r.Context(), "logtobff.response.write_failed")
	}
}
func fail(w http.ResponseWriter, r *http.Request, status int, code string, cause ...error) {
	fields := []any{"status", status, "reason", code}
	if len(cause) == 1 {
		fields = append(fields, sessionFailureFields(cause[0])...)
	}
	logs.WarnContextw(sessionDiagnosticContext(r.Context()), "logtobff.request.rejected", fields...)
	reply(w, r, status, map[string]string{"error": code})
}

type result struct {
	status         int
	data           any
	rotate, remove bool
	redirect       string
	principal      *Principal
	// cause stays private and is rendered only through bounded diagnostics.
	cause error
	// failureHandled means the handler already recorded its final rejection reason.
	failureHandled bool
}
type sessionHandler func(*http.Request, *session) result

func problem(status int, code string) result {
	return result{status: status, data: map[string]string{"error": code}}
}
func classify(err error) (outcome result) {
	defer func() { outcome.cause = err }()
	if errors.Is(err, _errMissing) {
		return problem(401, "session_expired")
	}
	if errors.Is(err, _errInvalid) {
		return problem(401, "session_invalid")
	}
	if errors.Is(err, _errBusy) {
		return problem(409, "session_busy")
	}
	var denied *accessError
	if errors.As(err, &denied) {
		return problem(denied.status, denied.code)
	}
	return problem(503, "identity_provider_unavailable")
}
func (a *Runtime) accountCenter(r *http.Request, s *session) result {
	if _, _, err := a.currentRequest(r.Context(), s, false); err != nil {
		return classify(err)
	}
	target := a.config.Endpoint + "/account/organizations"
	return result{status: 302, redirect: target}
}

// Require 是直接 Logto 浏览器会话路由模式，不接受 Bearer 或旧 Account 身份。
func (a *Runtime) Require(scopes ...string) gin.HandlerFunc {
	if a.globalAuthority != nil {
		return a.requireGlobal(scopes...)
	}
	return func(c *gin.Context) {
		called := false
		a.withReadSession(func(r *http.Request, s *session) result {
			if !a.csrfValid(r, s) {
				return problem(403, "csrf_rejected")
			}
			if s.Organization == "" {
				return problem(403, "organization_selection_required")
			}
			user, rows, err := a.currentRequest(r.Context(), s, a.config.RequireLiveProfileProjection)
			if err != nil {
				return classify(err)
			}
			if len(r.Header.Values("X-Organization-ID")) != 1 || len(r.Header.Values("X-Organization-Revision")) != 1 ||
				r.Header.Get("X-Organization-ID") != s.Organization || r.Header.Get("X-Organization-Revision") != s.Revision {
				return problem(409, "organization_identity_changed")
			}
			if a.config.APIResource == "" {
				if len(scopes) > 0 {
					return problem(403, "insufficient_scope")
				}
				deadline, err := sessionDeadline(s, a.store.nowTime())
				if err != nil {
					return classify(err)
				}
				username, organizationName := principalDisplayNames(user, rows, s.Organization)
				p := Principal{
					Issuer: a.config.Endpoint + "/oidc", UserID: s.Subject,
					OrganizationID: s.Organization, OrganizationIDs: organizationIDs(rows),
					Username: username, OrganizationName: organizationName,
					OrganizationRevision: s.Revision, ExpiresAt: deadline.Unix(),
				}
				return result{status: 200, principal: &p}
			}
			claims, err := a.organizationClaims(r.Context(), s, s.Organization)
			if err != nil {
				return classify(err)
			}
			for _, scope := range scopes {
				if scope == "" || !hasScope(claims, scope) {
					return problem(403, "insufficient_scope")
				}
			}
			deadline, err := a.provisionalSessionDeadline(r.Context(), s)
			if err != nil {
				return classify(err)
			}
			expiresAt := claims.ExpiresAt.Unix()
			if deadline.Unix() < expiresAt {
				expiresAt = deadline.Unix()
			}
			username, organizationName := principalDisplayNames(user, rows, claims.OrganizationID)
			p := Principal{
				Issuer: a.config.Endpoint + "/oidc", UserID: claims.Subject,
				OrganizationID: claims.OrganizationID, OrganizationIDs: organizationIDs(rows),
				Username: username, OrganizationName: organizationName, OrganizationRevision: s.Revision,
				DepartmentIDs: claims.DepartmentIDs, PrimaryDepartmentID: claims.PrimaryDepartmentID,
				Permissions: strings.Fields(claims.Scope), ExpiresAt: expiresAt,
			}
			return result{status: 200, principal: &p}
		}, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { called = true; c.Request = r; c.Next() }))(c.Writer, c.Request)
		if !called {
			c.Abort()
		}
	}
}

// withSession 在发布业务主体前保存刷新凭据并释放有界租约；业务逻辑不持有认证租约。
func (a *Runtime) withSession(next sessionHandler, authorized ...http.Handler) http.HandlerFunc {
	if a.config.APIResource == "" {
		return a.withReadSession(next, authorized...)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !a.validHost(r) {
			fail(w, r, 403, "host_rejected")
			return
		}
		if len(r.Header.Values("Authorization")) != 0 {
			fail(w, r, 400, "cookie_mode_rejects_bearer")
			return
		}
		if len(r.CookiesNamed(a.config.CookieName)) != 1 {
			fail(w, r, 401, "session_missing_or_ambiguous")
			return
		}
		cookie, err := r.Cookie(a.config.CookieName)
		if err != nil {
			fail(w, r, 401, "session_missing_or_ambiguous")
			return
		}
		var (
			originalRequest = r
			ctx, cancel     = context.WithTimeout(r.Context(), _authenticationTimeout)
		)
		defer cancel()
		r = r.WithContext(ctx)
		value, owner, err := a.store.acquire(r.Context(), cookie.Value)
		if err != nil {
			status, code := 503, "session_store_unavailable"
			if errors.Is(err, _errMissing) {
				status, code = 401, "session_expired"
			} else if errors.Is(err, _errInvalid) {
				status, code = 401, "session_invalid"
			} else if errors.Is(err, _errBusy) {
				status, code = 409, "session_busy"
			}
			fail(w, r, status, code, err)
			return
		}
		committed := false
		defer func() {
			if !committed {
				a.store.release(r.Context(), cookie.Value, owner)
			}
		}()
		var (
			previousOrganization, previousRevision = value.Organization, value.Revision
			outcome                                = next(r, value)
		)
		if value.Organization != "" && (previousOrganization != value.Organization || previousRevision != value.Revision) {
			outcome.rotate = true
		}
		if outcome.status == 401 {
			outcome.remove = true
		}
		nextID := cookie.Value
		if outcome.rotate {
			nextID, err = a.store.opaque()
			if err == nil {
				value.CSRF, err = a.store.opaque()
			}
			if err != nil {
				fail(w, r, 503, "session_entropy_unavailable")
				return
			}
		}
		save, cancelSave := context.WithTimeout(context.WithoutCancel(r.Context()), sessionRedisCommitTimeout)
		defer cancelSave()
		if err = a.store.commit(save, cookie.Value, owner, nextID, value, outcome.remove); err != nil {
			fail(w, r, 503, "session_commit_failed", err)
			return
		}
		committed = true
		if outcome.remove {
			a.setCookie(w, a.config.CookieName, "", -1)
		} else if outcome.rotate {
			a.setCookie(w, a.config.CookieName, nextID, sessionCookieMaxAge(value, a.store.nowTime()))
			if v, ok := outcome.data.(map[string]any); ok {
				v["csrf_token"] = value.CSRF
			}
		}
		if outcome.principal != nil && len(authorized) == 1 {
			authorized[0].ServeHTTP(w, originalRequest.WithContext(a.authorizedContext(originalRequest.Context(), nextID, *outcome.principal)))
			return
		}
		if outcome.redirect != "" {
			http.Redirect(w, r, outcome.redirect, 302)
			return
		}
		replyReadSession(w, r, outcome)
	}
}

// jxlog:nonbusiness 只装配已验证主体和请求绑定能力，不执行外部副作用。
func (a *Runtime) authorizedContext(ctx context.Context, id string, principal Principal) context.Context {
	if a.globalAuthority != nil {
		return context.WithValue(ctx, globalPrincipalKey{}, GlobalPrincipal{Issuer: principal.Issuer, UserID: principal.UserID, Username: principal.Username, Permissions: slices.Clone(principal.Permissions), Epoch: principal.OrganizationRevision, ExpiresAt: principal.ExpiresAt})
	}
	member := identity.Member{OrganizationID: principal.OrganizationID, UserID: principal.UserID}
	if displayContext, err := identity.WithDisplayNames(ctx, member, identity.DisplayNames{
		Username:         principal.Username,
		OrganizationName: principal.OrganizationName,
	}); err == nil {
		ctx = displayContext
	}
	ctx = context.WithValue(ctx, principalKey{}, principal)
	ctx = context.WithValue(ctx, passwordVerifierKey{}, func(ctx context.Context, password string) error {
		return a.verifyCurrentPassword(ctx, id, principal, password)
	})
	ctx = context.WithValue(ctx, revalidationKey{}, func(ctx context.Context) error {
		return a.revalidate(ctx, id, principal, principal.Permissions)
	})
	return context.WithValue(ctx, resourceGrantRevokeKey{}, &resourceGrantRevokeCapability{
		runtime: a, id: id, principal: principal,
	})
}

// jxlog:nonbusiness 仅投影已校验的组织目录，不发起额外请求。
func organizationIDs(rows []organization) []string {
	ids := make([]string, len(rows))
	for i, row := range rows {
		ids[i] = row.ID
	}
	return ids
}

func principalDisplayNames(user profile, rows []organization, organizationID string) (string, string) {
	username := user.Username
	if username == "" {
		username = user.Name
	}
	organizationName := ""
	for _, row := range rows {
		if row.ID == organizationID {
			organizationName = row.Name
			break
		}
	}
	names := identity.DisplayNames{Username: username, OrganizationName: organizationName}
	if names.Validate() != nil {
		return "", ""
	}
	names.Username = strings.TrimSpace(names.Username)
	names.OrganizationName = strings.TrimSpace(names.OrganizationName)
	return names.Username, names.OrganizationName
}
