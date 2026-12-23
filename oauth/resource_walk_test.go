package oauth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"authelia.com/provider/oauth2"

	"github.com/haakco/mcp-kit/oauth"
	"github.com/haakco/mcp-kit/oauth/consent"
	"github.com/haakco/mcp-kit/oauth/keys"
	"github.com/haakco/mcp-kit/oauth/storage"
	"github.com/haakco/mcp-kit/testkit"
)

const (
	walkResource  = "https://mcp.example.test/mcp"
	otherResource = "https://other.example.test/mcp"
	walkCallback  = "http://127.0.0.1/callback"
	walkState     = "state-123456"
)

// jsonStore keeps rows the way a database does: a session's data and claims
// come back as decoded JSON, not as the Go values that were saved.
type jsonStore struct{ *storage.MemoryStore }

func (s jsonStore) SaveSession(ctx context.Context, row storage.Session) error {
	raw, err := json.Marshal(row)
	if err != nil {
		return err
	}
	var stored storage.Session
	if err := json.Unmarshal(raw, &stored); err != nil {
		return err
	}
	return s.MemoryStore.SaveSession(ctx, stored)
}

// walkServer serves the OAuth endpoints and an MCP endpoint that accepts only
// tokens bound to walkResource.
func walkServer(t *testing.T, store storage.Store, audience string, withConsent bool) *httptest.Server {
	t.Helper()

	manager := keys.NewManager(keys.NewMemoryStore())
	if _, err := manager.EnsureSigningKey(t.Context()); err != nil {
		t.Fatalf("EnsureSigningKey() error = %v", err)
	}
	provider, err := oauth.New(oauth.Config{
		Issuer:        "https://mcp.example.test",
		Secret:        []byte("test-secret-must-be-32-bytes!!!!"),
		Store:         store,
		KeyManager:    manager,
		Audience:      audience,
		AllowedScopes: []string{"openid", "mcp.read", "offline_access"},
		DefaultScopes: []string{"openid", "mcp.read"},
	})
	if err != nil {
		t.Fatalf("oauth.New() error = %v", err)
	}

	mux := http.NewServeMux()
	subject := oauth.Subject{ID: "user-123", Email: "user@example.test", GrantedScopes: []string{"openid", "mcp.read"}}
	authorize := provider.AuthorizeHandler(func(*http.Request) (oauth.Subject, error) { return subject, nil })
	if withConsent {
		authorize = consentAuthorize(t, provider, subject)
	}
	mux.Handle("/oauth/authorize", authorize)
	mux.Handle("/oauth/token", provider.TokenHandler())
	mux.Handle("/oauth/register", oauth.NewRegistrationHandler(oauth.RegistrationConfig{
		Store:                          store,
		Audience:                       walkResource,
		AllowedScopes:                  []string{"openid", "mcp.read", "offline_access"},
		DefaultScopes:                  []string{"openid", "mcp.read"},
		DefaultTokenEndpointAuthMethod: "none",
	}))
	mux.Handle("/mcp", oauth.Bearer(oauth.BearerConfig{
		Introspector:     provider.OAuth2Provider(),
		SessionFactory:   func() oauth2.Session { return oauth.NewEmptySession() },
		ExpectedAudience: walkResource,
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	})))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

// consentAuthorize signs subject in and approves in one POST, through the
// kit's consent handler.
func consentAuthorize(t *testing.T, provider *oauth.Provider, subject oauth.Subject) http.Handler {
	t.Helper()

	handler, err := consent.NewHandler(consent.Config{
		Provider: provider,
		Authenticator: consent.AuthenticatorFunc(func(context.Context, string, string) (oauth.Subject, error) {
			return subject, nil
		}),
		Renderer:      consent.RendererFunc(func(http.ResponseWriter, consent.Page, consent.PageData) {}),
		ConsentPolicy: approveAll{},
		PublicURL:     "https://mcp.example.test",
	})
	if err != nil {
		t.Fatalf("NewHandler() error = %v", err)
	}
	return handler
}

type approveAll struct{}

func (approveAll) AllowsSkip(context.Context, oauth2.Client, oauth.Subject, []string) bool {
	return true
}

func (approveAll) ValidateScopes(context.Context, oauth.Subject, []string) error { return nil }

func registerWalkClient(t *testing.T, server *httptest.Server) string {
	t.Helper()

	response, err := http.Post(server.URL+"/oauth/register", "application/json",
		bytes.NewReader([]byte(`{"client_name":"walk","redirect_uris":["`+walkCallback+`"],"grant_types":["authorization_code","refresh_token"]}`)))
	if err != nil {
		t.Fatalf("POST register: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	body := readResponseBody(t, response)
	var registered struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal([]byte(body), &registered); err != nil || registered.ClientID == "" {
		t.Fatalf("registration status = %d, body=%s", response.StatusCode, body)
	}
	return registered.ClientID
}

func withResource(values url.Values, resource string) url.Values {
	if resource != "" {
		values.Set("resource", resource)
	}
	return values
}

func authorizeWalk(t *testing.T, server *httptest.Server, clientID, resource string, withConsent bool) string {
	t.Helper()

	values := withResource(url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {walkCallback},
		"response_type":         {"code"},
		"scope":                 {"openid mcp.read"},
		"state":                 {walkState},
		"code_challenge":        {pkceChallenge(legacyVerifier)},
		"code_challenge_method": {"S256"},
	}, resource)
	var response *http.Response
	var err error
	if withConsent {
		values.Set("action", "login")
		values.Set("username", "user@example.test")
		values.Set("password", "password")
		response, err = noRedirectClient().PostForm(server.URL+"/oauth/authorize", values)
	} else {
		response, err = noRedirectClient().Get(server.URL + "/oauth/authorize?" + values.Encode())
	}
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	body := readResponseBody(t, response)
	callback, err := url.Parse(response.Header.Get("Location"))
	if err != nil || callback.Query().Get("code") == "" {
		t.Fatalf("authorize status = %d, location = %q, body=%s", response.StatusCode, response.Header.Get("Location"), body)
	}
	return callback.Query().Get("code")
}

func postToken(t *testing.T, server *httptest.Server, values url.Values) (int, tokenPair) {
	t.Helper()

	response, err := http.PostForm(server.URL+"/oauth/token", values)
	if err != nil {
		t.Fatalf("POST token: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	var tokens tokenPair
	if err := json.Unmarshal([]byte(readResponseBody(t, response)), &tokens); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	return response.StatusCode, tokens
}

type tokenPair struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	Error        string `json:"error"`
}

func exchangeForm(clientID, code, resource string) url.Values {
	return withResource(url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {walkCallback},
		"code_verifier": {legacyVerifier},
	}, resource)
}

func refreshForm(clientID, refreshToken, resource string) url.Values {
	return withResource(url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {refreshToken},
	}, resource)
}

func assertUsable(t *testing.T, server *httptest.Server, step string, status int, tokens tokenPair) {
	t.Helper()

	if status != http.StatusOK {
		t.Fatalf("%s status = %d, error = %q, want 200", step, status, tokens.Error)
	}
	if wire := testkit.Post(t, server.URL+"/mcp", tokens.AccessToken, "server/discover", nil); wire.StatusCode != http.StatusOK {
		t.Fatalf("MCP call after %s status = %d, want 200; body=%s", step, wire.StatusCode, wire.Body)
	}
}

// walkHandlers are the two authorize handlers a consumer can mount.
var walkHandlers = []struct {
	name        string
	audience    string
	withConsent bool
}{
	{name: "authorize handler", audience: walkResource},
	{name: "consent handler", withConsent: true},
}

// TestSignInWalk registers a client, authorizes with PKCE, exchanges the code,
// calls the MCP endpoint and refreshes twice, with `resource` sent or left out
// at each step.
func TestSignInWalk(t *testing.T) {
	steps := []struct {
		name                         string
		authorize, exchange, refresh string
	}{
		{name: "resource at every step", authorize: walkResource, exchange: walkResource, refresh: walkResource},
		{name: "resource at authorize only", authorize: walkResource},
		{name: "resource at token requests only", exchange: walkResource, refresh: walkResource},
		{name: "no resource"},
	}
	for _, handler := range walkHandlers {
		for _, step := range steps {
			t.Run(handler.name+"/"+step.name, func(t *testing.T) {
				server := walkServer(t, jsonStore{storage.NewMemoryStore()}, handler.audience, handler.withConsent)
				clientID := registerWalkClient(t, server)
				code := authorizeWalk(t, server, clientID, step.authorize, handler.withConsent)

				status, tokens := postToken(t, server, exchangeForm(clientID, code, step.exchange))
				assertUsable(t, server, "exchange", status, tokens)
				for _, name := range []string{"first refresh", "second refresh"} {
					status, tokens = postToken(t, server, refreshForm(clientID, tokens.RefreshToken, step.refresh))
					assertUsable(t, server, name, status, tokens)
				}
			})
		}
	}
}

// allowOtherResource lets the client request a second resource, so only the
// original grant can refuse it.
func allowOtherResource(t *testing.T, store storage.Store, clientID string) {
	t.Helper()

	client, err := store.GetClient(t.Context(), clientID)
	if err != nil {
		t.Fatalf("GetClient() error = %v", err)
	}
	client.Audience = append(client.Audience, otherResource)
	if err := store.SaveClient(t.Context(), client); err != nil {
		t.Fatalf("SaveClient() error = %v", err)
	}
}

func assertInvalidTarget(t *testing.T, step string, status int, tokens tokenPair) {
	t.Helper()

	if status != http.StatusBadRequest || tokens.Error != "invalid_target" {
		t.Errorf("%s for another resource = %d %q, want 400 invalid_target", step, status, tokens.Error)
	}
}

func TestTokenRequestCannotChangeResource(t *testing.T) {
	for _, handler := range walkHandlers {
		for _, authorized := range []string{walkResource, ""} {
			for _, step := range []string{"exchange", "refresh"} {
				t.Run(handler.name+"/authorized "+authorized+"/"+step, func(t *testing.T) {
					store := jsonStore{storage.NewMemoryStore()}
					server := walkServer(t, store, handler.audience, handler.withConsent)
					clientID := registerWalkClient(t, server)
					allowOtherResource(t, store, clientID)
					code := authorizeWalk(t, server, clientID, authorized, handler.withConsent)

					form := exchangeForm(clientID, code, otherResource)
					if step == "refresh" {
						status, tokens := postToken(t, server, exchangeForm(clientID, code, authorized))
						assertUsable(t, server, "exchange", status, tokens)
						form = refreshForm(clientID, tokens.RefreshToken, otherResource)
					}
					status, tokens := postToken(t, server, form)
					assertInvalidTarget(t, step, status, tokens)
				})
			}
		}
	}
}

// TestTokensIssuedBeforeV070AcceptResource covers rows that recorded only an
// audience.
func TestTokensIssuedBeforeV070AcceptResource(t *testing.T) {
	for _, version := range []string{"v0.5.8", "v0.6.0"} {
		for _, resource := range []string{walkResource, otherResource} {
			t.Run(version+" "+resource, func(t *testing.T) {
				captured, store := loadLegacySessions(t, version, time.Now().Add(time.Hour))
				allowOtherResource(t, store, "pkce-client")
				server := walkServer(t, jsonStore{store}, walkResource, false)

				for step, form := range map[string]url.Values{
					"refresh":  refreshForm("pkce-client", captured.RefreshToken, resource),
					"exchange": exchangeForm("pkce-client", captured.Code, resource),
				} {
					status, tokens := postToken(t, server, form)
					if resource == walkResource {
						assertUsable(t, server, step, status, tokens)
					} else {
						assertInvalidTarget(t, step, status, tokens)
					}
				}
			})
		}
	}
}
