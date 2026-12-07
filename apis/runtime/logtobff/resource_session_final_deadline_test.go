package logtobff

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

// finalDeadlineFixture owns one real resource session and an atomic store clock.
type finalDeadlineFixture struct {
	runtime *Runtime
	cookie  *http.Cookie
	base    time.Time
	clock   atomic.Int64
	old     *session
}

// finalDeadlineReadHook advances the fixture clock after the final Redis read
// succeeds, before authorization can adopt the returned deadline.
type finalDeadlineReadHook struct {
	clock *atomic.Int64
	after time.Time
	reads atomic.Int64
}

type logoutCommitGate struct {
	centerRevoked chan struct{}
	finalRead     chan struct{}
	allowCommit   chan struct{}
}

// renewalDuringVerificationKeys preserves real signature verification and runs
// one real renewal after issuance has committed and before verification returns.
type renewalDuringVerificationKeys struct {
	base    signatureVerifier
	renew   func()
	entered atomic.Bool
}

// TestResourceSessionRejectsIdleExpiryAfterFinalRead rejects an unpublished
// session view when the idle deadline passes during its final Redis read.
func TestResourceSessionRejectsIdleExpiryAfterFinalRead(t *testing.T) {
	assertFinalDeadlineRejection(t, "session")
}

// TestResourceRequireRejectsIdleExpiryAfterFinalRead keeps the protected
// handler unreachable when the idle deadline passes during its final read.
func TestResourceRequireRejectsIdleExpiryAfterFinalRead(t *testing.T) {
	assertFinalDeadlineRejection(t, "protected")
}

func TestResourceRequireWaitsForLogoutCommitAfterCentralRevocation(t *testing.T) {
	fixture := newFinalDeadlineFixture(t)
	gate := &logoutCommitGate{centerRevoked: make(chan struct{}), finalRead: make(chan struct{}), allowCommit: make(chan struct{})}
	var release sync.Once
	unblock := func() { release.Do(func() { close(gate.allowCommit) }) }
	defer unblock()
	fixture.runtime.store.db.AddHook(gate)
	logout := make(chan int, 1)
	fixture.runtime.keys = &renewalDuringVerificationKeys{base: fixture.runtime.keys, renew: func() {
		// This verification follows successful online authority and resource mint.
		go func() {
			logout <- callAuth(fixture.runtime, http.MethodPost, "/auth/logout", "", fixture.cookie, fixture.old.CSRF).Code
		}()
		select {
		case <-gate.centerRevoked:
		case <-time.After(3 * time.Second):
			return
		}
	}}
	protected := make(chan renewalRaceResult, 1)
	go func() { protected <- fixture.request("protected") }()
	select {
	case <-gate.finalRead:
	case result := <-protected:
		t.Fatalf("protected route returned before the pending logout committed: HTTP %d", result.response.Code)
	case <-time.After(4 * time.Second):
		t.Fatal("protected route did not read Redis while the logout commit was pending")
	}
	unblock()
	select {
	case got := <-logout:
		if got != http.StatusOK {
			t.Fatalf("logout HTTP %d, want 200", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("logout did not complete")
	}
	select {
	case result := <-protected:
		if result.response.Code != http.StatusUnauthorized || result.businessCalls != 0 {
			t.Fatalf("revoked session received protected HTTP %d or reached business logic", result.response.Code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("protected request did not finish after logout")
	}
}

// TestResourceRequireKeepsRenewalDuringSignatureVerification covers a renewal
// after minting, so copying deadlines only during issuance cannot satisfy it.
func TestResourceRequireKeepsRenewalDuringSignatureVerification(t *testing.T) {
	var (
		fixture = newFinalDeadlineFixture(t)
		renewed *session
		gate    = &renewalDuringVerificationKeys{base: fixture.runtime.keys}
	)
	gate.renew = func() {
		fixture.clock.Store(fixture.base.Add(time.Second).UnixNano())
		response := renewalRequest(fixture.runtime, fixture.cookie, fixture.old.CSRF, nil)
		if response.Code != http.StatusOK || len(response.Result().Cookies()) != 0 {
			t.Fatalf("post-issuance renewal HTTP %d, cookie changes %d; want 200/0", response.Code, len(response.Result().Cookies()))
		}
		renewed = renewalReadSession(t, fixture.runtime, fixture.cookie)
		if !renewed.IdleUntil.After(fixture.old.IdleUntil) {
			t.Fatal("post-issuance renewal did not extend the committed idle deadline")
		}
		fixture.clock.Store(fixture.old.IdleUntil.Add(time.Second).UnixNano())
	}
	fixture.runtime.keys = gate
	observation := fixture.request("protected")
	if !gate.entered.Load() || renewed == nil {
		t.Fatal("protected request did not pass the post-issuance verification gate")
	}
	if observation.response.Code != http.StatusNoContent || observation.businessCalls != 1 || !observation.principalOK || len(observation.response.Result().Cookies()) != 0 {
		t.Fatalf("post-issuance renewed read HTTP %d, business calls %d, principal=%t, cookie changes %d; want 204/1/true/0", observation.response.Code, observation.businessCalls, observation.principalOK, len(observation.response.Result().Cookies()))
	}
	if observation.principal.ExpiresAt <= fixture.old.IdleUntil.Unix() || observation.principal.ExpiresAt > renewed.IdleUntil.Unix() {
		t.Error("protected principal did not adopt the currently renewed idle limit")
	}
	current := renewalReadSession(t, fixture.runtime, fixture.cookie)
	if !current.IdleUntil.Equal(renewed.IdleUntil) || !current.AbsoluteUntil.Equal(fixture.old.AbsoluteUntil) || !current.AuthenticatedAt.Equal(fixture.old.AuthenticatedAt) || current.CSRF != fixture.old.CSRF || current.Organization != fixture.old.Organization || current.Revision != fixture.old.Revision {
		t.Error("post-issuance read lost the committed renewal or changed authenticated identity")
	}
}

// newFinalDeadlineFixture completes login and short-idle setup before any
// route-specific Redis hook is installed, so initialization cannot be counted.
func newFinalDeadlineFixture(t *testing.T) *finalDeadlineFixture {
	t.Helper()
	var (
		a, authority = fixtureRuntime(t)
		fixture      = &finalDeadlineFixture{runtime: a, base: time.Now().UTC()}
	)
	fixture.clock.Store(fixture.base.UnixNano())
	a.store.now = func() time.Time { return time.Unix(0, fixture.clock.Load()).UTC() }
	fixture.cookie = loginFixture(t, a, authority)
	value, owner, err := a.store.acquire(context.Background(), fixture.cookie.Value)
	if err != nil {
		t.Fatal("cannot acquire the synthetic final-deadline session")
	}
	value.IdleUntil = fixture.base.Add(10 * time.Second)
	value.Until = value.IdleUntil
	if err := a.store.commit(context.Background(), fixture.cookie.Value, owner, fixture.cookie.Value, value, false /* remove */); err != nil {
		a.store.release(context.Background(), fixture.cookie.Value, owner)
		t.Fatal("cannot persist the synthetic final-deadline session")
	}
	fixture.old = renewalClone(t, value)
	return fixture
}

// assertFinalDeadlineRejection exercises an actual route and checks both the
// browser response and protected-context boundary without printing private data.
func assertFinalDeadlineRejection(t *testing.T, route string) {
	t.Helper()
	var (
		fixture = newFinalDeadlineFixture(t)
		hook    = &finalDeadlineReadHook{clock: &fixture.clock, after: fixture.old.IdleUntil.Add(time.Second)}
	)
	fixture.runtime.store.db.AddHook(hook)
	observation := fixture.request(route)
	if hook.reads.Load() != 1 || fixture.clock.Load() != hook.after.UnixNano() {
		t.Fatalf("final-deadline route completed %d final Redis reads, want exactly one before clock advance", hook.reads.Load())
	}
	if observation.response.Code != http.StatusUnauthorized || len(observation.response.Result().Cookies()) != 0 || observation.businessCalls != 0 || observation.principalOK || observation.principal.ExpiresAt != 0 {
		t.Fatalf("expired final result HTTP %d, cookie changes %d, business calls %d, principal=%t; want 401/0/0/false", observation.response.Code, len(observation.response.Result().Cookies()), observation.businessCalls, observation.principalOK)
	}
	var (
		body map[string]json.RawMessage
		code string
	)
	if json.Unmarshal(observation.response.Body.Bytes(), &body) != nil || len(body) != 1 || json.Unmarshal(body["error"], &code) != nil || code == "" {
		t.Error("expired final result published more than one bounded error field")
	}
}

// request exercises the real session handler or the real Require middleware;
// only the protected business callback records the published principal.
func (f *finalDeadlineFixture) request(route string) renewalRaceResult {
	if route == "session" {
		return renewalRaceResult{response: callAuth(f.runtime, http.MethodGet, "/auth/session", "", f.cookie, "")}
	}
	var (
		observation renewalRaceResult
		router      = gin.New()
	)
	router.POST("/protected", f.runtime.Require("read:credits"), func(c *gin.Context) {
		observation.businessCalls++
		observation.principal, observation.principalOK = FromContext(c.Request.Context())
		c.Status(http.StatusNoContent)
	})
	request := httptest.NewRequest(http.MethodPost, f.runtime.config.Origin+"/protected", nil)
	request.AddCookie(f.cookie)
	request.Header.Set("Origin", f.runtime.config.Origin)
	request.Header.Set("X-CSRF-Token", f.old.CSRF)
	request.Header.Set("X-Organization-ID", f.old.Organization)
	request.Header.Set("X-Organization-Revision", f.old.Revision)
	observation.response = httptest.NewRecorder()
	router.ServeHTTP(observation.response, request)
	return observation
}

// DialHook preserves the fixture client's existing connection hooks.
func (*finalDeadlineReadHook) DialHook(next redis.DialHook) redis.DialHook { return next }

// ProcessPipelineHook preserves the fixture client's existing pipeline hooks.
func (*finalDeadlineReadHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

// ProcessHook observes successful reads without inspecting private session data.
func (h *finalDeadlineReadHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, command redis.Cmder) error {
		if err := next(ctx, command); err != nil {
			return err
		}
		args := command.Args()
		if command.Name() == "eval" && len(args) > 1 && args[1] == readAfterAuthorityScript && h.reads.Add(1) == 1 {
			h.clock.Store(h.after.UnixNano())
		}
		return nil
	}
}

func (*logoutCommitGate) DialHook(next redis.DialHook) redis.DialHook { return next }

func (*logoutCommitGate) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

// ProcessHook pauses the local delete after the real logout handler receives
// central success. It only inspects the fixed Lua source and removal flag.
func (g *logoutCommitGate) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, command redis.Cmder) error {
		args := command.Args()
		if command.Name() == "eval" && len(args) > 1 {
			script, _ := args[1].(string)
			if script == readAfterAuthorityScript {
				err := next(ctx, command)
				close(g.finalRead)
				return err
			}
			if strings.Contains(script, "if ARGV[5]=='1' then") && args[len(args)-1] == "1" {
				close(g.centerRevoked)
				select {
				case <-g.allowCommit:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}
		return next(ctx, command)
	}
}

// VerifySignature executes the nested renewal only after real verification
// succeeds; the atomic gate lets that renewal verify its own token normally.
func (g *renewalDuringVerificationKeys) VerifySignature(ctx context.Context, raw string) ([]byte, error) {
	payload, err := g.base.VerifySignature(ctx, raw)
	if err == nil && g.entered.CompareAndSwap(false, true) {
		g.renew()
	}
	return payload, err
}
