package logtobff

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"
)

// DelegatedSession redeems a single request-bound ticket over the configured
// Logto origin. Only an authenticated internal listener may call this method.
// The public browser session middleware never consumes these credentials.
func (a *Runtime) DelegatedSession(ctx context.Context, verifier, ticket, digest string) (context.Context, error) {
	if a == nil || a.store == nil || a.store.db == nil || a.http == nil || a.config.APIResource == "" ||
		!strings.HasPrefix(a.config.Endpoint, "https://") || a.config.ClientID == "" || len(verifier) < 32 ||
		len(ticket) < 32 || len(ticket) > 4096 || len(digest) != 64 || ctx.Value(principalKey{}) != nil {
		return nil, ErrAuthorizationChanged
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return nil, ErrAuthorizationChanged
	}
	return a.redeem(ctx, verifier, ticket, digest, func(ctx context.Context, id string, ttl time.Duration) (bool, error) {
		return a.store.db.SetNX(ctx, a.store.prefix+"delegated:"+id, "1", ttl).Result()
	})
}

type delegationReply struct {
	Principal
	Client    string   `json:"target_client"`
	Resource  string   `json:"target_resource"`
	Digest    string   `json:"request_digest"`
	Companies []string `json:"organization_ids"`
	Nonce     string   `json:"nonce"`
}

func (a *Runtime) redeem(ctx context.Context, verifier, ticket, digest string, reserve func(context.Context, string, time.Duration) (bool, error)) (context.Context, error) {
	fetch := func(ctx context.Context) (delegationReply, error) {
		var result delegationReply
		check, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(check, http.MethodPost, a.config.Endpoint+"/oidc/delegated-session", http.NoBody)
		if err != nil {
			return result, ErrUnavailable
		}
		req.SetBasicAuth(a.config.ClientID, verifier)
		req.Header.Set("X-JX-Session-Ticket", ticket)
		req.Header.Set("X-JX-Request-Digest", digest)
		resp, err := a.http.Do(req)
		if err != nil {
			return result, ErrUnavailable
		}
		defer resp.Body.Close()
		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			return result, ErrAuthorizationChanged
		}
		if resp.StatusCode != 200 {
			return result, ErrUnavailable
		}
		payload, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
		if err != nil || len(payload) > 65536 || json.Unmarshal(payload, &result) != nil {
			return result, ErrUnavailable
		}
		now := time.Now().Unix()
		if result.Issuer != a.config.Endpoint+"/oidc" || result.Client != a.config.ClientID || result.Resource != a.config.APIResource ||
			result.Digest != digest || len(result.Nonce) != 32 || result.UserID == "" || result.OrganizationID == "" ||
			result.OrganizationRevision == "" || result.ExpiresAt <= now || result.ExpiresAt > now+65 {
			return result, ErrAuthorizationChanged
		}
		if _, err := hex.DecodeString(result.Nonce); err != nil {
			return result, ErrAuthorizationChanged
		}
		if !slices.Contains(result.Companies, result.OrganizationID) {
			return result, ErrAuthorizationChanged
		}
		result.OrganizationIDs = slices.Clone(result.Companies)
		result.Permissions = slices.DeleteFunc(result.Permissions, func(scope string) bool { return !slices.Contains(a.config.Scopes, scope) })
		return result, nil
	}
	initial, err := fetch(ctx)
	if err != nil {
		return nil, err
	}
	ok, err := reserve(ctx, initial.Nonce, 70*time.Second)
	if err != nil {
		return nil, ErrUnavailable
	}
	if !ok {
		return nil, ErrAuthorizationChanged
	}
	ctx = context.WithValue(ctx, principalKey{}, initial.Principal)
	return context.WithValue(ctx, revalidationKey{}, func(current context.Context) error {
		next, err := fetch(current)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(initial, next) {
			return ErrAuthorizationChanged
		}
		return nil
	}), nil
}
