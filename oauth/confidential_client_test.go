package oauth_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/haakco/mcp-kit/oauth"
	"github.com/haakco/mcp-kit/oauth/storage"
)

const (
	confidentialClient   = "confidential-client"
	confidentialCallback = "https://client.example.test/callback"
	testClientSecret     = "test-client-secret"
	wrongClientSecret    = "wrong-client-secret"
)

func hashTestSecret(t *testing.T) string {
	t.Helper()

	hash, err := bcrypt.GenerateFromPassword([]byte(testClientSecret), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash client secret: %v", err)
	}
	return string(hash)
}

// postOAuth posts a form to an OAuth endpoint. A basicID sends the client's
// credentials in the Authorization header.
func postOAuth(t *testing.T, endpoint string, form url.Values, basicID, basicSecret string) (int, string) {
	t.Helper()

	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicID != "" {
		request.SetBasicAuth(basicID, basicSecret)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("POST %s: %v", endpoint, err)
	}
	defer func() { _ = response.Body.Close() }()
	return response.StatusCode, readResponseBody(t, response)
}

func signInConfidential(t *testing.T, server *httptest.Server) tokenPair {
	t.Helper()

	response, err := noRedirectClient().Get(server.URL + "/oauth/authorize?" + url.Values{
		"client_id":             {confidentialClient},
		"redirect_uri":          {confidentialCallback},
		"response_type":         {"code"},
		"scope":                 {"openid mcp.read"},
		"state":                 {walkState},
		"code_challenge":        {pkceChallenge(legacyVerifier)},
		"code_challenge_method": {"S256"},
	}.Encode())
	if err != nil {
		t.Fatalf("GET authorize: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	callback, err := response.Location()
	if err != nil {
		t.Fatalf("authorize status = %d: %v", response.StatusCode, err)
	}

	form := exchangeForm("", callback.Query().Get("code"), "")
	form.Del("client_id")
	form.Set("redirect_uri", confidentialCallback)
	status, body := postOAuth(t, server.URL+"/oauth/token", form, confidentialClient, testClientSecret)
	if status != http.StatusOK {
		t.Fatalf("exchange status = %d, body = %s", status, body)
	}
	return decodeTokens(t, body)
}

func decodeTokens(t *testing.T, body string) tokenPair {
	t.Helper()

	var tokens tokenPair
	if err := json.Unmarshal([]byte(body), &tokens); err != nil {
		t.Fatalf("decode tokens: %v", err)
	}
	return tokens
}

func newConfidentialServer(t *testing.T, emitter *recordingAuditEmitter) (*httptest.Server, *oauth.Provider) {
	t.Helper()

	store := jsonStore{storage.NewMemoryStore()}
	if err := store.SaveClient(t.Context(), storage.Client{
		ID:               confidentialClient,
		RedirectURIs:     []string{confidentialCallback},
		GrantTypes:       []string{"authorization_code", "refresh_token"},
		ResponseTypes:    []string{"code"},
		Scopes:           []string{"openid", "mcp.read"},
		Audience:         []string{walkResource},
		ClientSecretHash: hashTestSecret(t),
	}); err != nil {
		t.Fatalf("SaveClient() error = %v", err)
	}
	savePKCEClient(t, store.MemoryStore)
	cfg := oauth.Config{RefreshReplayWindow: time.Minute}
	if emitter != nil {
		cfg.AuditEmitter = emitter
	}
	provider := newTestProviderWithConfig(t, store, cfg)
	server := newOAuthTestServer(provider)
	t.Cleanup(server.Close)
	return server, provider
}

// A repeated refresh is answered from a cache. That answer holds live tokens, so
// it must need the client's secret as the first one did.
func TestRepeatedRefreshNeedsClientSecret(t *testing.T) {
	emitter := &recordingAuditEmitter{}
	server, _ := newConfidentialServer(t, emitter)
	endpoint := server.URL + "/oauth/token"
	form := refreshForm(confidentialClient, signInConfidential(t, server).RefreshToken, "")
	anonymous := refreshForm("", form.Get("refresh_token"), "")
	anonymous.Del("client_id")

	status, first := postOAuth(t, endpoint, anonymous, confidentialClient, testClientSecret)
	if status != http.StatusOK {
		t.Fatalf("refresh status = %d, body = %s", status, first)
	}

	refused := map[string]struct {
		form   url.Values
		id     string
		secret string
	}{
		"no credentials":                {form: anonymous},
		"client ID without its secret":  {form: form},
		"wrong secret in the header":    {form: anonymous, id: confidentialClient, secret: wrongClientSecret},
		"wrong secret in the form":      {form: withSecret(form, wrongClientSecret)},
		"credentials of another client": {form: anonymous, id: "pkce-client", secret: testClientSecret},
	}
	for name, request := range refused {
		t.Run(name, func(t *testing.T) {
			status, body := postOAuth(t, endpoint, request.form, request.id, request.secret)
			if tokens := decodeTokens(t, body); tokens.Error != "invalid_client" || tokens.AccessToken != "" {
				t.Errorf("status = %d, error = %q, has a token = %t, want invalid_client", status, tokens.Error, tokens.AccessToken != "")
			}
		})
	}

	status, repeated := postOAuth(t, endpoint, anonymous, confidentialClient, testClientSecret)
	if status != http.StatusOK || repeated != first {
		t.Errorf("repeat with the secret = %d, same response = %t, want 200 and the same response", status, repeated == first)
	}
	replayed := findAuditEvent(t, emitter.snapshot(), "oauth_refresh", "replayed")
	if replayed.ClientID != confidentialClient {
		t.Errorf("replay audit client = %q, want %q", replayed.ClientID, confidentialClient)
	}
	rotated := findAuditEvent(t, emitter.snapshot(), "oauth_refresh", "rotated")
	assertMetadataEqual(t, replayed, "refresh_token_fingerprint", rotated.Metadata["refresh_token_fingerprint"])
}

func withSecret(form url.Values, secret string) url.Values {
	cloned := url.Values{"client_secret": {secret}}
	for key, values := range form {
		cloned[key] = values
	}
	return cloned
}

func TestRevocationNeedsClientSecret(t *testing.T) {
	server, provider := newConfidentialServer(t, nil)
	tokens := signInConfidential(t, server)
	endpoint := server.URL + "/oauth/revoke"
	form := url.Values{"token": {tokens.AccessToken}}

	if status, _ := postOAuth(t, endpoint, form, confidentialClient, wrongClientSecret); status != http.StatusUnauthorized {
		t.Errorf("revoke with a wrong secret = %d, want 401", status)
	}
	foreign := url.Values{"token": {tokens.AccessToken}, "client_id": {"pkce-client"}}
	if status, _ := postOAuth(t, endpoint, foreign, "", ""); status == http.StatusOK {
		t.Error("another client revoked the token")
	}
	if status := bearerStatus(provider, tokens.AccessToken); status != http.StatusOK {
		t.Fatalf("bearer status = %d after refused revocations, want 200", status)
	}

	if status, body := postOAuth(t, endpoint, form, confidentialClient, testClientSecret); status != http.StatusOK {
		t.Fatalf("revoke status = %d, body = %s", status, body)
	}
	if status := bearerStatus(provider, tokens.AccessToken); status != http.StatusUnauthorized {
		t.Errorf("bearer status = %d after revocation, want 401", status)
	}
	refreshToken := refreshForm(confidentialClient, tokens.RefreshToken, "")
	if status, _ := postOAuth(t, server.URL+"/oauth/token", withSecret(refreshToken, testClientSecret), "", ""); status == http.StatusOK {
		t.Error("refresh token still works after revocation")
	}
}

// A confidential client needs its secret to use a refresh token, so the MCP
// endpoint must not accept one in place of an access token.
func TestBearerRefusesRefreshToken(t *testing.T) {
	server, provider := newConfidentialServer(t, nil)
	if status := bearerStatus(provider, signInConfidential(t, server).RefreshToken); status != http.StatusUnauthorized {
		t.Errorf("bearer status = %d for a refresh token, want 401", status)
	}
}
