package logtobff

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"time"

	"github.com/JUXON-AI/jxpkg/logs"
	"github.com/logto-io/go/v2/client"
	"github.com/logto-io/go/v2/core"
)

// prepareIdentity proves the subject and rotates tokens under the fenced lease.
// Display authority is fetched by currentRequest from the mandatory online identity read.
func (a *Runtime) prepareIdentity(ctx context.Context, value *session) error {
	if value.SDK == nil {
		return &accessError{status: 401, code: "session_invalid"}
	}
	token, err := a.sdk(ctx, value.SDK).GetAccessToken("")
	if err != nil {
		return sdkFailure(err)
	}
	if token.ExpiresAt <= time.Now().Add(_authenticationTimeout).Unix() {
		delete(value.SDK, client.StorageKeyAccessTokenMap)
		token, err = a.sdk(ctx, value.SDK).GetAccessToken("")
		if err != nil {
			return sdkFailure(err)
		}
	}
	if token.ExpiresAt <= time.Now().Add(_authenticationTimeout).Unix() {
		return errors.New("identity token lifetime insufficient")
	}
	claims, err := a.sdk(ctx, value.SDK).GetIdTokenClaims()
	if err != nil || claims.Sub != value.Subject {
		return &accessError{status: 401, code: "subject_mismatch"}
	}
	return nil
}

// applyIdentityPreparationFailure 只让确定性认证拒绝改写持久化组织。
func applyIdentityPreparationFailure(value *session, err error) bool {
	if err == nil {
		return false
	}
	remove := classify(err).status == http.StatusUnauthorized
	if identityErrorRevokesOrganization(err) {
		value.Organization = ""
	}
	return remove
}

type beginIdentityPhase uint8

const (
	_beginIdentityAcquire beginIdentityPhase = iota + 1
	_beginIdentityPrepare
	_beginIdentityCommit
)

// beginIdentityError identifies the completed begin stage without losing the
// underlying matchable cause or exposing provider and storage details.
type beginIdentityError struct {
	phase beginIdentityPhase
	cause error
}

// Error returns a fixed description that cannot expose the wrapped cause.
func (*beginIdentityError) Error() string { return "authentication session beginning failed" }

// Unwrap preserves the caller's errors.Is and errors.As contracts.
func (e *beginIdentityError) Unwrap() error { return e.cause }

// beginReadIdentity uses a credential with enough lifetime for the entire
// online check. Only the leased path can refresh or remove stored credentials.
func (a *Runtime) beginReadIdentity(ctx context.Context, id string) (*session, error) {
	if a.globalAuthority != nil {
		return a.beginIdentity(ctx, id)
	}
	started := time.Now()
	value, err := a.store.read(ctx, id, false)
	recordIdentityPhase(ctx, "bff.begin.read", started)
	if err != nil {
		return nil, &beginIdentityError{phase: _beginIdentityAcquire, cause: err}
	}
	// This is the SDK v2 cache key for the token with no resource or organization.
	var tokens map[string]client.AccessToken
	if json.Unmarshal([]byte(value.SDK[client.StorageKeyAccessTokenMap]), &tokens) == nil {
		token := tokens["@"]
		if token.Token != "" && token.ExpiresAt > time.Now().Add(2*_authenticationTimeout).Unix() {
			claims, err := core.DecodeIdToken(value.SDK[client.StorageKeyIdToken])
			if err == nil && claims.Sub != "" && claims.Sub == value.Subject {
				return value, nil
			}
		}
	}
	return a.beginIdentity(ctx, id)
}

// beginIdentity 在短租约内持久化凭据轮换，随后释放租约供普通请求并行在线复核。
func (a *Runtime) beginIdentity(ctx context.Context, id string) (*session, error) {
	var (
		started           = time.Now()
		value, owner, err = a.store.acquire(ctx, id)
	)
	recordIdentityPhase(ctx, "bff.begin.acquire", started)
	if err != nil {
		return nil, &beginIdentityError{phase: _beginIdentityAcquire, cause: err}
	}
	committed := false
	defer func() {
		if !committed {
			a.store.release(ctx, id, owner)
		}
	}()
	started = time.Now()
	prepareErr := a.prepareIdentity(ctx, value)
	recordIdentityPhase(ctx, "bff.begin.prepare", started)
	remove := applyIdentityPreparationFailure(value, prepareErr)
	// Even when the later online authority check fails, persist a rotated refresh
	// token so a provider response cannot strand a still-valid browser session.
	save, cancel := context.WithTimeout(context.WithoutCancel(ctx), sessionRedisCommitTimeout)
	defer cancel()
	started = time.Now()
	commitErr := a.store.commit(save, id, owner, id, value, remove)
	recordIdentityPhase(ctx, "bff.begin.commit", started)
	if commitErr != nil {
		return nil, &beginIdentityError{phase: _beginIdentityCommit, cause: commitErr}
	}
	committed = true
	if prepareErr != nil {
		return value, &beginIdentityError{phase: _beginIdentityPrepare, cause: prepareErr}
	}
	return value, nil
}

// finishIdentity 重新读取最新会话，只合并安全快照仍匹配的身份结果，不写回旧 SDK。
// SDK updates do not affect parallel reads; logout, identity or CSRF changes
// invalidate an old request, and destructive invalidation requires the captured
// SDK generation to remain current.
func (a *Runtime) finishIdentity(ctx context.Context, id, nextID string, before, value *session, remove bool) error {
	started := time.Now()
	current, owner, err := a.store.acquire(ctx, id)
	recordIdentityPhase(ctx, "bff.finish.acquire", started)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			a.store.release(ctx, id, owner)
		}
	}()
	if remove && !maps.Equal(before.SDK, current.SDK) {
		return identityUpdateConflict()
	}
	if err := mergeIdentityUpdate(current, before, value, a.store.nowTime()); err != nil {
		return err
	}
	current.Organization, current.Revision, current.CSRF = value.Organization, value.Revision, value.CSRF
	save, cancel := context.WithTimeout(context.WithoutCancel(ctx), sessionRedisCommitTimeout)
	defer cancel()
	started = time.Now()
	commitErr := a.store.commit(save, id, owner, nextID, current, remove)
	recordIdentityPhase(ctx, "bff.finish.commit", started)
	if commitErr != nil {
		return commitErr
	}
	committed = true
	value.SDK = current.SDK
	value.Until = current.Until
	value.PolicyVersion = current.PolicyVersion
	value.AuthenticatedAt = current.AuthenticatedAt
	value.IdleUntil = current.IdleUntil
	value.AbsoluteUntil = current.AbsoluteUntil
	return nil
}

// finishReadIdentity verifies the latest local authority after the online
// check. A logout or organization switch committed during it must win.
func (a *Runtime) finishReadIdentity(ctx context.Context, id, nextID string, before, value *session, remove bool) error {
	if a.globalAuthority != nil || remove || id != nextID || value.Organization != before.Organization ||
		value.Revision != before.Revision || value.CSRF != before.CSRF || !value.IdleUntil.Equal(before.IdleUntil) {
		return a.finishIdentity(ctx, id, nextID, before, value, remove)
	}
	started := time.Now()
	current, err := a.store.read(ctx, id, true)
	recordIdentityPhase(ctx, "bff.finish.read", started)
	if errors.Is(err, _errBusy) {
		return a.finishIdentity(ctx, id, nextID, before, value, remove)
	}
	if err != nil {
		return err
	}
	if err := mergeIdentityUpdate(current, before, value, a.store.nowTime()); err != nil {
		return err
	}
	value.IdleUntil, value.Until = current.IdleUntil, current.Until
	return nil
}

func identityUpdateConflict() error {
	return &accessError{status: 409, code: "organization_identity_changed"}
}

// mergeIdentityUpdate adopts only a deadline extension from a snapshot that may
// have run in parallel with an identity read. The current Redis record remains
// authoritative for SDK rotation, logout, CSRF and identity changes.
func mergeIdentityUpdate(current, before, value *session, now time.Time) error {
	changed := identityUpdateConflict
	if current.Subject != before.Subject || current.Organization != before.Organization || current.Revision != before.Revision || current.CSRF != before.CSRF {
		return changed()
	}
	if err := validateSessionSchema(current, now); err != nil {
		return err
	}
	if err := validateSessionSchema(value, now); err != nil {
		return err
	}
	if before.PolicyVersion != sessionPolicyVersion || current.PolicyVersion != sessionPolicyVersion || value.PolicyVersion != sessionPolicyVersion ||
		!current.AuthenticatedAt.Equal(before.AuthenticatedAt) || !value.AuthenticatedAt.Equal(before.AuthenticatedAt) ||
		!current.AbsoluteUntil.Equal(before.AbsoluteUntil) || !value.AbsoluteUntil.Equal(before.AbsoluteUntil) {
		return changed()
	}
	idle := current.IdleUntil
	if value.IdleUntil.After(idle) {
		idle = value.IdleUntil
	}
	current.IdleUntil = idle
	current.Until = idle
	return nil
}

// withReadSession keeps mandatory online authority reads outside the lease.
// Resource credentials are minted at their original point in the check under
// their own fenced lease, before the final identity merge publishes a result.
func (a *Runtime) withReadSession(next sessionHandler, authorized ...http.Handler) http.HandlerFunc {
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
		ctx, cancel := context.WithTimeout(r.Context(), _authenticationTimeout)
		defer cancel()
		value, err := a.beginReadIdentity(ctx, cookie.Value)
		if err != nil {
			outcome := classify(err)
			if a.config.APIResource == "" {
				fail(w, r, outcome.status, "session_unavailable", err)
				return
			}
			var beginning *beginIdentityError
			if errors.As(err, &beginning) && beginning.phase == _beginIdentityCommit {
				outcome = problem(http.StatusServiceUnavailable, "session_commit_failed")
			} else if beginning != nil && beginning.phase == _beginIdentityPrepare {
				// The preparation's removal has already committed. Acquisition
				// and failed commits do not own browser-cookie revocation.
				if outcome.status == http.StatusUnauthorized {
					a.setCookie(w, a.config.CookieName, "", -1)
				}
			} else if outcome.status == http.StatusServiceUnavailable {
				outcome = problem(http.StatusServiceUnavailable, "session_store_unavailable")
			}
			outcome.cause = err
			replyReadSession(w, r, outcome)
			return
		}
		before := *value
		before.SDK = maps.Clone(value.SDK)
		if a.config.APIResource != "" {
			ctx = context.WithValue(ctx, resourceReadClaimsKey{}, &resourceReadClaims{runtime: a, id: cookie.Value, before: &before, value: value})
		}
		outcome := next(r.WithContext(ctx), value)
		if value.Organization != "" && (value.Organization != before.Organization || value.Revision != before.Revision) {
			outcome.rotate = true
		}
		outcome.remove = outcome.remove || outcome.status == 401
		nextID := cookie.Value
		if outcome.rotate && !outcome.remove {
			nextID, err = a.store.opaque()
			if err == nil {
				value.CSRF, err = a.store.opaque()
			}
			if err != nil {
				fail(w, r, 503, "session_entropy_unavailable")
				return
			}
		}
		if err := a.finishReadIdentity(ctx, cookie.Value, nextID, &before, value, outcome.remove); err != nil {
			failed := classify(err)
			fail(w, r, failed.status, "session_changed_or_unavailable", err)
			return
		}
		if !outcome.remove {
			deadline, deadlineErr := sessionDeadline(value, a.store.nowTime())
			if deadlineErr != nil {
				failed := classify(deadlineErr)
				fail(w, r, failed.status, "session_changed_or_unavailable", deadlineErr)
				return
			}
			if data, ok := outcome.data.(map[string]any); ok {
				data["expires_at"] = deadline.Unix()
				data["absolute_expires_at"] = value.AbsoluteUntil.Unix()
			}
			if outcome.principal != nil && outcome.principal.ExpiresAt > deadline.Unix() {
				outcome.principal.ExpiresAt = deadline.Unix()
			}
		}
		if outcome.remove {
			a.setCookie(w, a.config.CookieName, "", -1)
		} else if outcome.rotate {
			a.setCookie(w, a.config.CookieName, nextID, sessionCookieMaxAge(value, a.store.nowTime()))
			if data, ok := outcome.data.(map[string]any); ok {
				data["csrf_token"] = value.CSRF
			}
		}
		if outcome.principal != nil && len(authorized) == 1 {
			ctx := a.authorizedContext(r.Context(), nextID, *outcome.principal)
			authorized[0].ServeHTTP(w, r.WithContext(ctx))
			return
		}
		if outcome.redirect != "" {
			http.Redirect(w, r, outcome.redirect, 302)
			return
		}
		replyReadSession(w, r, outcome)
	}
}

func (a *Runtime) revalidateIdentity(ctx context.Context, id string, expected Principal, scopes []string) error {
	if len(scopes) > 0 {
		return ErrAuthorizationChanged
	}
	ctx, cancel := context.WithTimeout(ctx, _authenticationTimeout)
	defer cancel()
	value, err := a.beginReadIdentity(ctx, id)
	if err != nil {
		status := classify(err).status
		if status == 401 || status == 403 || status == 409 {
			return ErrAuthorizationChanged
		}
		return ErrUnavailable
	}
	before := *value
	if value.Subject != expected.UserID || value.Organization != expected.OrganizationID || value.Revision != expected.OrganizationRevision {
		return ErrAuthorizationChanged
	}
	_, _, err = a.currentRequest(ctx, value, false)
	valid := value.Organization == expected.OrganizationID && value.Revision == expected.OrganizationRevision
	outcome := classify(err)
	if err == nil {
		// 敏感结果路径无法发送新 Cookie，留给下一次 session 请求采纳中央新身份。
		value.Organization, value.Revision = before.Organization, before.Revision
	}
	if commitErr := a.finishReadIdentity(ctx, id, id, &before, value, err != nil && outcome.status == 401); commitErr != nil {
		status := classify(commitErr).status
		if status == 401 || status == 403 || status == 409 {
			return ErrAuthorizationChanged
		}
		return ErrUnavailable
	}
	if err != nil {
		if outcome.status == 401 || outcome.status == 403 {
			return ErrAuthorizationChanged
		}
		return ErrUnavailable
	}
	if !valid {
		return ErrAuthorizationChanged
	}
	return nil
}

// replyReadSession owns the final read response and its single safe rejection
// record, including preparation errors returned after begin has committed.
func replyReadSession(w http.ResponseWriter, r *http.Request, outcome result) {
	if outcome.status >= http.StatusBadRequest && !outcome.failureHandled {
		fields := []any{"status", outcome.status}
		if detail, ok := outcome.data.(map[string]string); ok {
			fields = append(fields, "reason", detail["error"])
		}
		if outcome.cause != nil {
			fields = append(fields, sessionFailureFields(outcome.cause)...)
		}
		logs.WarnContextw(sessionDiagnosticContext(r.Context()), "logtobff.request.rejected", fields...)
	}
	reply(w, r, outcome.status, outcome.data)
}
