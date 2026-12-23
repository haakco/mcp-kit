package oauth_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"authelia.com/provider/oauth2"

	"github.com/haakco/mcp-kit/oauth"
	"github.com/haakco/mcp-kit/oauth/storage"
)

// legacySessions is what a kit release that ran on ory/fosite issued and stored
// for one PKCE sign-in. testdata/sessions_<version>.json was captured by running
// that release.
type legacySessions struct {
	Code         string            `json:"code"`
	AccessToken  string            `json:"access_token"`
	RefreshToken string            `json:"refresh_token"`
	Sessions     []storage.Session `json:"sessions"`
}

const legacyVerifier = "test-code-verifier-1234567890-must-be-at-least-43-characters-long"

// loadLegacySessions stores the captured rows with every token expiry moved to
// expiresAt, because the captured expiries are in the past.
func loadLegacySessions(t *testing.T, version string, expiresAt time.Time) (legacySessions, *storage.MemoryStore) {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("testdata", "sessions_"+version+".json"))
	if err != nil {
		t.Fatalf("read captured sessions: %v", err)
	}
	var captured legacySessions
	if err := json.Unmarshal(raw, &captured); err != nil {
		t.Fatalf("decode captured sessions: %v", err)
	}

	store := storage.NewMemoryStore()
	savePKCEClient(t, store)
	for _, row := range captured.Sessions {
		expiries, ok := legacySessionData(t, row)["expires_at"].(map[string]any)
		if !ok {
			t.Fatalf("captured %s row has no expires_at", row.Type)
		}
		for tokenType := range expiries {
			expiries[tokenType] = expiresAt.UTC().Format(time.RFC3339Nano)
		}
		if err := store.SaveSession(t.Context(), row); err != nil {
			t.Fatalf("save captured %s row: %v", row.Type, err)
		}
	}
	return captured, store
}

func legacySessionData(t *testing.T, row storage.Session) map[string]any {
	t.Helper()

	session, ok := row.Data["session"].(map[string]any)
	if !ok {
		t.Fatalf("captured %s row has no session", row.Type)
	}
	return session
}

func bearerStatus(provider *oauth.Provider, token string) int {
	handler := oauth.Bearer(oauth.BearerConfig{
		Introspector:   provider.OAuth2Provider(),
		SessionFactory: func() oauth2.Session { return oauth.NewEmptySession() },
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response.Code
}

func TestTokensIssuedBeforeV070StillWork(t *testing.T) {
	for _, version := range []string{"v0.5.8", "v0.6.0"} {
		t.Run(version, func(t *testing.T) {
			captured, store := loadLegacySessions(t, version, time.Now().Add(time.Hour))
			provider := newTestProvider(t, store)
			server := newOAuthTestServer(provider)
			defer server.Close()

			if status := bearerStatus(provider, captured.AccessToken); status != http.StatusOK {
				t.Errorf("access token status = %d, want 200", status)
			}
			refreshed := refreshTokenRequest(t, server.URL, captured.RefreshToken)
			defer func() { _ = refreshed.Body.Close() }()
			if body := readResponseBody(t, refreshed); refreshed.StatusCode != http.StatusOK {
				t.Errorf("refresh status = %d, want 200; body=%s", refreshed.StatusCode, body)
			}
			exchanged := exchangeCode(t, server, captured.Code, legacyVerifier)
			defer func() { _ = exchanged.Body.Close() }()
			if body := readResponseBody(t, exchanged); exchanged.StatusCode != http.StatusOK {
				t.Errorf("code exchange status = %d, want 200; body=%s", exchanged.StatusCode, body)
			}
		})
	}
}

func TestExpiredTokensIssuedBeforeV070AreRefused(t *testing.T) {
	captured, store := loadLegacySessions(t, "v0.6.0", time.Now().Add(-time.Minute))
	provider := newTestProvider(t, store)
	server := newOAuthTestServer(provider)
	defer server.Close()

	if status := bearerStatus(provider, captured.AccessToken); status != http.StatusUnauthorized {
		t.Errorf("access token status = %d, want 401", status)
	}
	refreshed := refreshTokenRequest(t, server.URL, captured.RefreshToken)
	defer func() { _ = refreshed.Body.Close() }()
	if refreshed.StatusCode == http.StatusOK {
		t.Error("expired refresh token was accepted")
	}
}
