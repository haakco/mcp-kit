package oauth_test

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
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

// legacySessions holds the credentials of one PKCE sign-in whose rows a kit
// release on ory/fosite stored. testdata/sessions_<version>.json was captured by
// running that release; only the credentials and the row signatures derived from
// them are made here, in the format that release used.
type legacySessions struct {
	Code         string
	AccessToken  string
	RefreshToken string
}

const legacyVerifier = "test-code-verifier-1234567890-must-be-at-least-43-characters-long"

// legacyToken builds a token as fosite's HMAC strategy did and returns it with
// its signature.
func legacyToken(t *testing.T, prefix string) (token, signature string) {
	t.Helper()

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("read random key: %v", err)
	}
	mac := hmac.New(sha512.New512_256, []byte("test-secret-must-be-32-bytes!!!!"))
	_, _ = mac.Write(key)
	signature = base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return prefix + base64.RawURLEncoding.EncodeToString(key) + "." + signature, signature
}

// loadLegacySessions stores the captured rows with every token expiry moved to
// expiresAt, because the captured expiries are in the past.
func loadLegacySessions(t *testing.T, version string, expiresAt time.Time) (legacySessions, *storage.MemoryStore) {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("testdata", "sessions_"+version+".json"))
	if err != nil {
		t.Fatalf("read captured sessions: %v", err)
	}
	var rows []storage.Session
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("decode captured sessions: %v", err)
	}

	var issued legacySessions
	signatures := map[string]string{}
	issued.Code, signatures[storage.SessionTypeAuthorizationCode] = legacyToken(t, "ory_ac_")
	issued.AccessToken, signatures[storage.SessionTypeAccessToken] = legacyToken(t, "ory_at_")
	issued.RefreshToken, signatures[storage.SessionTypeRefreshToken] = legacyToken(t, "ory_rt_")
	signatures[storage.SessionTypePKCE] = signatures[storage.SessionTypeAuthorizationCode]
	signatures[storage.SessionTypeOIDC] = issued.Code

	store := storage.NewMemoryStore()
	savePKCEClient(t, store)
	for _, row := range rows {
		row.Signature = signatures[row.Type]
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
	return issued, store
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
		Introspector:     provider.OAuth2Provider(),
		SessionFactory:   func() oauth2.Session { return oauth.NewEmptySession() },
		ExpectedAudience: walkResource,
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
