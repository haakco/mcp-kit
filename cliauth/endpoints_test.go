package cliauth_test

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/haakco/mcp-kit/cliauth"
)

func saveExpiredLogin(t *testing.T, login *cliauth.Login) {
	t.Helper()
	if err := login.Store.SaveHost(mustHost(t, login.Issuer), cliauth.Credentials{
		Issuer:       login.Issuer,
		ClientID:     testClientID,
		AccessToken:  "expired",
		RefreshToken: "refresh-token-1",
		ExpiresAt:    time.Now().Add(-time.Hour),
	}); err != nil {
		t.Fatalf("save: %v", err)
	}
}

// A caller that sets only the endpoints it needs to log in still gets its refresh
// token revoked on logout.
func TestLogoutDiscoversMissingRevocationEndpoint(t *testing.T) {
	fake := newFakeAuthServer(t)
	login, _ := newTestLogin(t, fake.server.URL)
	login.Endpoints = cliauth.Endpoints{
		Authorization: fake.server.URL + "/oauth/authorize",
		Token:         fake.server.URL + "/oauth/token",
	}
	saveExpiredLogin(t, login)

	if err := login.Logout(t.Context()); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if len(fake.revokeForms) != 1 || fake.revokeForms[0].Get("token") != "refresh-token-1" {
		t.Errorf("revocations = %v, want one for the refresh token", fake.revokeForms)
	}
}

// Only revocation needs the missing endpoint, so an issuer without metadata must
// not stop a refresh.
func TestRefreshWithSuppliedEndpointsNeedsNoMetadata(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, _ *http.Request) {
		writeTokenJSON(t, w, "fresh", "refresh-token-2", 3600)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	login, _ := newTestLogin(t, server.URL)
	login.Endpoints = cliauth.Endpoints{
		Authorization: server.URL + "/oauth/authorize",
		Token:         server.URL + "/oauth/token",
	}
	saveExpiredLogin(t, login)

	if token, err := login.GetAccessToken(t.Context()); err != nil || token != "fresh" {
		t.Errorf("GetAccessToken() = %q, %v, want the refreshed token", token, err)
	}
}

// The endpoints must share the issuer's origin, and a redirect must not carry the
// refresh token past that check.
func TestTokensAreNotSentToRedirectTarget(t *testing.T) {
	var leaked atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		leaked.Add(1)
		writeTokenJSON(t, w, "chosen-by-other-host", "", 3600)
	}))
	defer other.Close()
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer issuer.Close()
	login, _ := newTestLogin(t, issuer.URL)
	login.Endpoints = cliauth.Endpoints{
		Authorization: issuer.URL + "/oauth/authorize",
		Token:         issuer.URL + "/oauth/token",
		Revocation:    issuer.URL + "/oauth/revoke",
	}
	saveExpiredLogin(t, login)

	if token, err := login.GetAccessToken(t.Context()); err == nil {
		t.Errorf("GetAccessToken() = %q, want an error", token)
	}
	if got := leaked.Load(); got != 0 {
		t.Errorf("refresh reached the other host %d times", got)
	}
	leaked.Store(0)
	saveExpiredLogin(t, login)
	if err := login.Logout(t.Context()); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if got := leaked.Load(); got != 0 {
		t.Errorf("logout reached the other host %d times", got)
	}
}
