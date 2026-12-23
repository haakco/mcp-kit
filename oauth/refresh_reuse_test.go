package oauth_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/haakco/mcp-kit/oauth"
	"github.com/haakco/mcp-kit/oauth/storage"
)

// replicas starts two providers that share one store and clock, as two
// processes behind a load balancer do.
type replicas struct {
	a, b      *httptest.Server
	providers [2]*oauth.Provider
	now       time.Time
}

func newReplicas(t *testing.T, replayWindow time.Duration) *replicas {
	t.Helper()

	store := storage.NewMemoryStore()
	savePKCEClient(t, store)
	pair := &replicas{now: time.Now()}
	servers := [2]*httptest.Server{}
	for i := range servers {
		pair.providers[i] = newTestProviderWithConfig(t, jsonStore{store}, oauth.Config{
			RefreshReplayWindow: replayWindow,
			Now:                 func() time.Time { return pair.now },
		})
		servers[i] = newOAuthTestServer(pair.providers[i])
		t.Cleanup(servers[i].Close)
	}
	pair.a, pair.b = servers[0], servers[1]
	return pair
}

func (r *replicas) signIn(t *testing.T) tokenPair {
	t.Helper()

	code := authorizeCode(t, r.a, legacyVerifier, walkState)
	status, tokens := postToken(t, r.a, exchangeForm("pkce-client", code, ""))
	if status != http.StatusOK {
		t.Fatalf("exchange status = %d, error = %q", status, tokens.Error)
	}
	return tokens
}

func refresh(t *testing.T, server *httptest.Server, token string) tokenPair {
	t.Helper()

	status, tokens := postToken(t, server, refreshForm("pkce-client", token, ""))
	if status != http.StatusOK {
		t.Fatalf("refresh status = %d, error = %q, want 200", status, tokens.Error)
	}
	return tokens
}

func assertReuseRevokes(t *testing.T, pair *replicas, server *httptest.Server, reused string, live tokenPair) {
	t.Helper()

	if status, tokens := postToken(t, server, refreshForm("pkce-client", reused, "")); status != http.StatusBadRequest || tokens.Error != "invalid_grant" {
		t.Fatalf("reused token = %d %q, want 400 invalid_grant", status, tokens.Error)
	}
	if status, _ := postToken(t, pair.b, refreshForm("pkce-client", live.RefreshToken, "")); status == http.StatusOK {
		t.Error("newest refresh token still works after reuse, want the family revoked")
	}
	if status := bearerStatus(pair.providers[1], live.AccessToken); status != http.StatusUnauthorized {
		t.Errorf("newest access token status = %d after reuse, want 401", status)
	}
}

func TestParallelRefreshAcrossReplicasKeepsClientSignedIn(t *testing.T) {
	pair := newReplicas(t, 0)
	tokens := pair.signIn(t)

	first := refresh(t, pair.a, tokens.RefreshToken)
	pair.now = pair.now.Add(storage.RefreshTokenGracePeriod - time.Second)
	second := refresh(t, pair.b, tokens.RefreshToken)

	for name, issued := range map[string]tokenPair{"first": first, "second": second} {
		if status := bearerStatus(pair.providers[0], issued.AccessToken); status != http.StatusOK {
			t.Errorf("%s access token status = %d, want 200", name, status)
		}
		refresh(t, pair.b, issued.RefreshToken)
	}
}

func TestRefreshTokenReuseRevokesFamilyAcrossReplicas(t *testing.T) {
	// A replay cache in one process must not hide reuse from shared storage.
	for name, replayWindow := range map[string]time.Duration{"no replay cache": 0, "replay cache": time.Hour} {
		t.Run(name+"/after the grace period", func(t *testing.T) {
			for _, reuseOn := range []string{"same replica", "other replica"} {
				t.Run(reuseOn, func(t *testing.T) {
					pair := newReplicas(t, replayWindow)
					tokens := pair.signIn(t)
					live := refresh(t, pair.a, tokens.RefreshToken)

					pair.now = pair.now.Add(storage.RefreshTokenGracePeriod)
					server := pair.a
					if reuseOn == "other replica" {
						server = pair.b
					}
					assertReuseRevokes(t, pair, server, tokens.RefreshToken, live)
				})
			}
		})
		t.Run(name+"/after its successor was used", func(t *testing.T) {
			pair := newReplicas(t, replayWindow)
			tokens := pair.signIn(t)
			next := refresh(t, pair.a, tokens.RefreshToken)
			live := refresh(t, pair.b, next.RefreshToken)
			assertReuseRevokes(t, pair, pair.a, tokens.RefreshToken, live)
		})
	}
}

func TestRepeatedRefreshDoesNotExtendGracePeriod(t *testing.T) {
	pair := newReplicas(t, 0)
	tokens := pair.signIn(t)
	refresh(t, pair.a, tokens.RefreshToken)
	pair.now = pair.now.Add(storage.RefreshTokenGracePeriod / 2)
	live := refresh(t, pair.b, tokens.RefreshToken)
	pair.now = pair.now.Add(storage.RefreshTokenGracePeriod / 2)
	assertReuseRevokes(t, pair, pair.a, tokens.RefreshToken, live)
}
