package oauth_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"authelia.com/provider/oauth2"
	"github.com/modelcontextprotocol/go-sdk/auth/extauth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/haakco/mcp-kit/oauth"
	"github.com/haakco/mcp-kit/oauth/storage"
	"github.com/haakco/mcp-kit/oidc"
)

const (
	machineClient = "mc_ci"
	machineOwner  = "42"
)

// machineServer serves the token endpoint, discovery and an MCP endpoint that
// echoes the identity its bearer middleware found.
type machineServer struct {
	*httptest.Server
	store    *storage.MemoryStore
	resource string
	resolved []string
}

func ownerOf(context.Context, string) (oauth.Subject, error) {
	return oauth.Subject{ID: machineOwner, Email: "owner@example.test"}, nil
}

func newMachineServer(t *testing.T, resolve oauth.ClientSubjectResolver) *machineServer {
	t.Helper()

	mux := http.NewServeMux()
	server := &machineServer{Server: httptest.NewServer(mux), store: storage.NewMemoryStore()}
	t.Cleanup(server.Close)
	server.resource = server.URL + "/mcp"

	recorded := resolve
	if resolve != nil {
		recorded = func(ctx context.Context, clientID string) (oauth.Subject, error) {
			server.resolved = append(server.resolved, clientID)
			return resolve(ctx, clientID)
		}
	}
	provider := newTestProviderWithConfig(t, jsonStore{server.store}, oauth.Config{
		Issuer:            server.URL,
		ClientCredentials: recorded,
		ClientIDMetadata:  oauth.ClientIDMetadataConfig{AllowLoopback: true},
	})
	provider.RegisterRoutes(mux, "/oauth", func(*http.Request) (oauth.Subject, error) {
		return oauth.Subject{}, errors.New("no browser session")
	})
	discovery := oidc.NewDiscoveryConfig(server.URL, []string{"mcp.read", "mcp.write"})
	discovery.ClientCredentialsSupported = resolve != nil
	discovery.RegisterRoutes(mux, oidc.RouteConfig{})
	mux.Handle("/mcp", oauth.Bearer(oauth.BearerConfig{
		Introspector:        provider.OAuth2Provider(),
		ExpectedAudience:    server.resource,
		RequiredScopes:      []string{"mcp.read"},
		ResourceMetadataURL: server.URL + "/.well-known/oauth-protected-resource/mcp",
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "%s %s", oauth.GetUserID(r.Context()), strings.Join(oauth.GetScopes(r.Context()), ","))
	})))

	server.saveClient(t, nil)
	return server
}

// saveClient stores machineClient after change edits it.
func (s *machineServer) saveClient(t *testing.T, change func(*storage.Client)) {
	t.Helper()

	client := storage.Client{
		ID:               machineClient,
		Name:             "CI",
		GrantTypes:       []string{"client_credentials"},
		Scopes:           []string{"mcp.read", "offline_access"},
		Audience:         []string{s.resource},
		ClientSecretHash: hashTestSecret(t),
	}
	if change != nil {
		change(&client)
	}
	if err := s.store.SaveClient(t.Context(), client); err != nil {
		t.Fatalf("SaveClient() error = %v", err)
	}
}

type machineToken struct {
	AccessToken string  `json:"access_token"`
	TokenType   string  `json:"token_type"`
	ExpiresIn   float64 `json:"expires_in"`
	Scope       string  `json:"scope"`
	Error       string  `json:"error"`
}

func machineForm(extra url.Values) url.Values {
	form := url.Values{"grant_type": {"client_credentials"}}
	for key, values := range extra {
		form[key] = values
	}
	return form
}

func (s *machineServer) token(t *testing.T, extra url.Values, secret string) (int, machineToken, string) {
	t.Helper()

	status, body := postOAuth(t, s.URL+"/oauth/token", machineForm(extra), machineClient, secret)
	return status, decodeMachineToken(t, body), body
}

func decodeMachineToken(t *testing.T, body string) machineToken {
	t.Helper()

	var token machineToken
	if err := json.Unmarshal([]byte(body), &token); err != nil {
		t.Fatalf("decode token response %q: %v", body, err)
	}
	return token
}

func (s *machineServer) call(t *testing.T, token string) (int, string) {
	t.Helper()

	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.resource, http.NoBody)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("POST /mcp: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	return response.StatusCode, readResponseBody(t, response)
}

func TestClientCredentialsTokenActsAsOwner(t *testing.T) {
	tests := map[string]url.Values{
		"no scope":                          nil,
		"held scope":                        {"scope": {"mcp.read"}},
		"held and excess scope":             {"scope": {"mcp.read mcp.write"}},
		"named resource":                    {"resource": {"RESOURCE"}},
		"secret in the form":                {"client_id": {machineClient}, "client_secret": {testClientSecret}},
		"grant type with surrounding space": {"grant_type": {" client_credentials "}},
	}
	for name, extra := range tests {
		t.Run(name, func(t *testing.T) {
			server := newMachineServer(t, ownerOf)
			if extra.Has("resource") {
				extra.Set("resource", server.resource)
			}
			basicID := machineClient
			if extra.Has("client_secret") {
				basicID = ""
			}

			status, body := postOAuth(t, server.URL+"/oauth/token", machineForm(extra), basicID, testClientSecret)
			token := decodeMachineToken(t, body)
			if status != http.StatusOK {
				t.Fatalf("status = %d, body = %s", status, body)
			}
			if strings.Contains(body, "refresh_token") || strings.Contains(body, "id_token") {
				t.Error("response holds more than an access token")
			}
			if token.TokenType != "bearer" || token.ExpiresIn < 3590 || token.ExpiresIn > 3600 {
				t.Errorf("token_type = %q, expires_in = %v, want bearer for an hour", token.TokenType, token.ExpiresIn)
			}
			if strings.Contains(token.Scope, "mcp.write") {
				t.Errorf("scope = %q, includes one the client does not hold", token.Scope)
			}

			status, identity := server.call(t, token.AccessToken)
			if want := machineOwner + " " + strings.ReplaceAll(token.Scope, " ", ","); status != http.StatusOK || identity != want {
				t.Errorf("MCP call = %d %q, want 200 %q", status, identity, want)
			}
		})
	}
}

// The stored row must expire, because cleanup keeps rows without an expiry.
func TestClientCredentialsSessionStoresExpiry(t *testing.T) {
	store := &savedSessions{MemoryStore: storage.NewMemoryStore()}
	if err := store.SaveClient(t.Context(), storage.Client{
		ID:               machineClient,
		GrantTypes:       []string{"client_credentials"},
		Scopes:           []string{"mcp.read"},
		Audience:         []string{walkResource},
		ClientSecretHash: hashTestSecret(t),
	}); err != nil {
		t.Fatalf("SaveClient() error = %v", err)
	}
	server := newOAuthTestServer(newTestProviderWithConfig(t, store, oauth.Config{ClientCredentials: ownerOf}))
	defer server.Close()

	if status, body := postOAuth(t, server.URL+"/oauth/token", machineForm(nil), machineClient, testClientSecret); status != http.StatusOK {
		t.Fatalf("status = %d, body = %s", status, body)
	}
	if len(store.rows) != 1 || store.rows[0].Type != storage.SessionTypeAccessToken || store.rows[0].ExpiresAt == nil {
		t.Errorf("saved sessions = %+v, want one access token with an expiry", store.rows)
	}
}

type savedSessions struct {
	*storage.MemoryStore
	rows []storage.Session
}

func (s *savedSessions) SaveSession(ctx context.Context, row storage.Session) error {
	s.rows = append(s.rows, row)
	return s.MemoryStore.SaveSession(ctx, row)
}

func TestClientCredentialsRefusals(t *testing.T) {
	tests := []struct {
		name      string
		change    func(*storage.Client)
		extra     url.Values
		secret    string
		wantError string
	}{
		{name: "wrong secret", secret: wrongClientSecret, wantError: "invalid_client"},
		{name: "only excess scope", extra: url.Values{"scope": {"mcp.write"}}, wantError: "invalid_scope"},
		{name: "client without scopes", change: func(c *storage.Client) { c.Scopes = nil }, wantError: "invalid_scope"},
		{name: "wrong resource", extra: url.Values{"resource": {otherResource}}, wantError: "invalid_target"},
		{name: "wrong audience", extra: url.Values{"audience": {otherResource}}, wantError: "invalid_target"},
		{
			name:      "client of another resource that names none",
			change:    func(c *storage.Client) { c.Audience = []string{otherResource} },
			wantError: "invalid_target",
		},
		{
			name:      "client without the grant",
			change:    func(c *storage.Client) { c.GrantTypes = []string{"authorization_code", "refresh_token"} },
			wantError: "unauthorized_client",
		},
		{
			name:      "public client with a secret",
			change:    func(c *storage.Client) { c.IsPublic = true },
			wantError: "unauthorized_client",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := newMachineServer(t, ownerOf)
			server.saveClient(t, tt.change)
			secret := tt.secret
			if secret == "" {
				secret = testClientSecret
			}
			status, token, body := server.token(t, tt.extra, secret)
			assertRefused(t, status, token, body, tt.wantError)
			if len(server.resolved) != 0 {
				t.Errorf("resolver was called for %v before the request was accepted", server.resolved)
			}
		})
	}
}

func assertRefused(t *testing.T, status int, token machineToken, body, wantError string) {
	t.Helper()

	if status < http.StatusBadRequest || token.Error != wantError || token.AccessToken != "" {
		t.Errorf("status = %d, body = %s, want %s and no token", status, body, wantError)
	}
}

func TestClientCredentialsRefusesClientsWithoutSecret(t *testing.T) {
	server := newMachineServer(t, ownerOf)
	server.saveClient(t, func(c *storage.Client) { c.IsPublic, c.ClientSecretHash = true, "" })
	metadata := newMetadataServer(t)
	metadata.body = strings.Replace(metadata.validDocument(), `"refresh_token"`, `"client_credentials"`, 1)

	for name, clientID := range map[string]string{"public client": machineClient, "metadata document": metadata.clientID()} {
		t.Run(name, func(t *testing.T) {
			status, body := postOAuth(t, server.URL+"/oauth/token", machineForm(url.Values{"client_id": {clientID}}), "", "")
			assertRefused(t, status, decodeMachineToken(t, body), body, "unauthorized_client")
		})
	}
	if metadata.hits.Load() == 0 {
		t.Error("the metadata document was not fetched, so its client was not tested")
	}
	if len(server.resolved) != 0 {
		t.Errorf("resolver was called for %v", server.resolved)
	}
}

func TestClientCredentialsResolverRefusals(t *testing.T) {
	tests := []struct {
		name      string
		subject   oauth.Subject
		err       error
		wantError string
	}{
		{name: "OAuth error", err: oauth2.ErrUnauthorizedClient.WithWrap(errors.New("owner is disabled")), wantError: "unauthorized_client"},
		{name: "other error", err: errors.New("database host db-7 is down"), wantError: "server_error"},
		{name: "empty user", subject: oauth.Subject{Email: "owner@example.test"}, wantError: "server_error"},
		{name: "blank user", subject: oauth.Subject{ID: " "}, wantError: "server_error"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := newMachineServer(t, func(context.Context, string) (oauth.Subject, error) { return tt.subject, tt.err })
			status, token, body := server.token(t, nil, testClientSecret)
			assertRefused(t, status, token, body, tt.wantError)
			if strings.Contains(body, "db-7") {
				t.Errorf("body = %s, leaks the resolver's error", body)
			}
		})
	}
}

func TestClientCredentialsDisabledWithoutResolver(t *testing.T) {
	server := newMachineServer(t, nil)
	status, token, body := server.token(t, nil, testClientSecret)
	assertRefused(t, status, token, body, "unsupported_grant_type")
}

func TestDeletedClientLosesAccess(t *testing.T) {
	store := &deletableClients{MemoryStore: storage.NewMemoryStore()}
	if err := store.SaveClient(t.Context(), storage.Client{
		ID:               machineClient,
		GrantTypes:       []string{"client_credentials"},
		Scopes:           []string{"mcp.read"},
		Audience:         []string{walkResource},
		ClientSecretHash: hashTestSecret(t),
	}); err != nil {
		t.Fatalf("SaveClient() error = %v", err)
	}
	provider := newTestProviderWithConfig(t, store, oauth.Config{ClientCredentials: ownerOf})
	server := newOAuthTestServer(provider)
	defer server.Close()
	_, body := postOAuth(t, server.URL+"/oauth/token", machineForm(nil), machineClient, testClientSecret)
	live := decodeMachineToken(t, body).AccessToken
	if status := bearerStatus(provider, live); status != http.StatusOK {
		t.Fatalf("bearer status = %d before deletion, want 200", status)
	}

	store.deleted = true
	if status := bearerStatus(provider, live); status != http.StatusUnauthorized {
		t.Errorf("bearer status = %d after deletion, want 401", status)
	}
	status, body := postOAuth(t, server.URL+"/oauth/token", machineForm(nil), machineClient, testClientSecret)
	assertRefused(t, status, decodeMachineToken(t, body), body, "invalid_client")
}

type deletableClients struct {
	*storage.MemoryStore
	deleted bool
}

func (s *deletableClients) GetClient(ctx context.Context, clientID string) (storage.Client, error) {
	if s.deleted {
		return storage.Client{}, storage.ErrNotFound
	}
	return s.MemoryStore.GetClient(ctx, clientID)
}

func TestClientCredentialsTokenCanBeRevoked(t *testing.T) {
	server := newMachineServer(t, ownerOf)
	_, token, _ := server.token(t, nil, testClientSecret)
	form := url.Values{"token": {token.AccessToken}}

	if status, _ := postOAuth(t, server.URL+"/oauth/revoke", form, machineClient, wrongClientSecret); status != http.StatusUnauthorized {
		t.Errorf("revoke with a wrong secret = %d, want 401", status)
	}
	if status, _ := server.call(t, token.AccessToken); status != http.StatusOK {
		t.Fatalf("MCP call = %d after a refused revocation, want 200", status)
	}
	if status, body := postOAuth(t, server.URL+"/oauth/revoke", form, machineClient, testClientSecret); status != http.StatusOK {
		t.Fatalf("revoke status = %d, body = %s", status, body)
	}
	if status, _ := server.call(t, token.AccessToken); status != http.StatusUnauthorized {
		t.Errorf("MCP call = %d after revocation, want 401", status)
	}
}

// The SDK's own client asks for every scope the server advertises, so a client
// limited to some of them must still get a token.
func TestSDKClientCredentialsHandler(t *testing.T) {
	server := newMachineServer(t, ownerOf)
	handler, err := extauth.NewClientCredentialsHandler(&extauth.ClientCredentialsHandlerConfig{
		Credentials: &oauthex.ClientCredentials{
			ClientID:         machineClient,
			ClientSecretAuth: &oauthex.ClientSecretAuth{ClientSecret: testClientSecret},
			Issuer:           server.URL,
		},
	})
	if err != nil {
		t.Fatalf("NewClientCredentialsHandler() error = %v", err)
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.resource, http.NoBody)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	challenge, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("POST /mcp: %v", err)
	}
	defer func() { _, _ = io.Copy(io.Discard, challenge.Body); _ = challenge.Body.Close() }()
	if err := handler.Authorize(t.Context(), request, challenge); err != nil {
		t.Fatalf("Authorize() error = %v", err)
	}
	source, err := handler.TokenSource(t.Context())
	if err != nil {
		t.Fatalf("TokenSource() error = %v", err)
	}
	token, err := source.Token()
	if err != nil {
		t.Fatalf("Token() error = %v", err)
	}
	if status, identity := server.call(t, token.AccessToken); status != http.StatusOK || !strings.HasPrefix(identity, machineOwner+" ") {
		t.Errorf("MCP call = %d %q, want 200 as user %s", status, identity, machineOwner)
	}
}
