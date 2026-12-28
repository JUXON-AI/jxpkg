package logtobff

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDelegationBoundSession(t *testing.T) {
	digest := strings.Repeat("a", 64)
	verifier := strings.Repeat("v", 40)
	ticket := strings.Repeat("t", 64)
	reply := delegationReply{Companies: []string{"org"}, Principal: Principal{UserID: "member", OrganizationID: "org", OrganizationRevision: "v1", ExpiresAt: time.Now().Unix() + 35, Permissions: []string{"oa:read"}}, Client: "test", Resource: "oa", Digest: digest, Nonce: strings.Repeat("a", 32)}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, key, ok := r.BasicAuth()
		if !ok || id != "test" || key != verifier || r.Header.Get("X-JX-Session-Ticket") != ticket || r.URL.Path != "/oidc/delegated-session" {
			http.Error(w, "", 403)
			return
		}
		v := reply
		v.Issuer = "https://" + r.Host + "/oidc"
		if err := json.NewEncoder(w).Encode(v); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	a := &Runtime{config: Config{ClientID: "test", Endpoint: server.URL, APIResource: "oa", Scopes: []string{"oa:read"}}, http: server.Client()}
	used := false
	reserve := func(_ context.Context, n string, d time.Duration) (bool, error) {
		if n != reply.Nonce || d < time.Minute {
			t.Fatal("bad replay key")
		}
		if used {
			return false, nil
		}
		used = true
		return true, nil
	}
	ctx := context.Background()
	if _, err := a.DelegatedSession(ctx, verifier, ticket, digest); err == nil {
		t.Fatal("missing store accepted")
	}
	if _, err := a.redeem(ctx, verifier, ticket, "changed", reserve); err != ErrAuthorizationChanged {
		t.Fatal(err)
	}
	verified, err := a.redeem(ctx, verifier, ticket, digest, reserve)
	if err != nil {
		t.Fatal(err)
	}
	p, ok := FromContext(verified)
	if !ok || p.UserID != "member" || Revalidate(verified) != nil {
		t.Fatal("identity or revalidation")
	}
	if _, err = a.redeem(ctx, verifier, ticket, digest, reserve); err != ErrAuthorizationChanged {
		t.Fatal("replay")
	}
	reply.Permissions = nil
	if Revalidate(verified) != ErrAuthorizationChanged {
		t.Fatal("stale permissions")
	}
	reply.ExpiresAt = 0
	if _, err = a.redeem(ctx, verifier, ticket, digest, reserve); err != ErrAuthorizationChanged {
		t.Fatal("expired")
	}
}
