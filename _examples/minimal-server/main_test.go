package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/haakco/mcp-kit/cliauth"
	"github.com/haakco/mcp-kit/testkit"
)

func TestMinimalServerDiscoveryAndToolsList(t *testing.T) {
	handler, err := newHandler()
	if err != nil {
		t.Fatalf("newHandler() error = %v", err)
	}

	discovery := httptest.NewRecorder()
	handler.ServeHTTP(discovery, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
	if discovery.Code != http.StatusOK {
		t.Fatalf("discovery status = %d, want 200", discovery.Code)
	}

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	mcpURL := server.URL + "/mcp"

	// MCP 2026-07-28 has no initialize handshake: discovery is the first request.
	discover := testkit.DiscoverURL(t, mcpURL, "example-token")
	if !slices.Equal(discover.SupportedVersions, mcp.SupportedProtocolVersions()) {
		t.Fatalf("supportedVersions = %v, want every revision the SDK serves", discover.SupportedVersions)
	}

	registered := testkit.ListToolsURL(t, mcpURL, "example-token")
	testkit.AssertChecklistCoverage(t, registered, []string{"hello_world"})

	wire := testkit.Post(t, mcpURL, "example-token", "tools/list", nil)
	if wire.StatusCode != http.StatusOK {
		t.Fatalf("tools/list status = %d, want 200; body=%s", wire.StatusCode, wire.Body)
	}
	if sessionID := wire.Header.Get("Mcp-Session-Id"); sessionID != "" {
		t.Fatalf("Mcp-Session-Id = %q, want no session header in stateless mode", sessionID)
	}
	var payload map[string]any
	if err := json.Unmarshal(wire.JSON(), &payload); err != nil {
		t.Fatalf("decode tools/list response: %v", err)
	}
	result := payload["result"].(map[string]any)
	tools := result["tools"].([]any)
	tool := tools[0].(map[string]any)
	if tool["name"] != "hello_world" {
		t.Fatalf("tool name = %#v, want hello_world", tool["name"])
	}
	if result["cacheScope"] != "private" {
		t.Fatalf("cacheScope = %#v, want private", result["cacheScope"])
	}
}

// TestMinimalServerSignsInCLI runs cliauth against the kit's own provider: a
// browser login, an MCP call, a refresh and a second MCP call.
func TestMinimalServerSignsInCLI(t *testing.T) {
	server := httptest.NewUnstartedServer(nil)
	issuer := "http://" + server.Listener.Addr().String()
	t.Setenv("MCP_KIT_EXAMPLE_ISSUER", issuer)
	handler, err := newHandler()
	if err != nil {
		t.Fatalf("newHandler() error = %v", err)
	}
	server.Config.Handler = handler
	server.Start()
	t.Cleanup(server.Close)

	login, err := cliauth.NewLogin(cliauth.LoginOptions{
		Issuer:   issuer,
		ClientID: cliClientID,
		Resource: issuer + "/mcp",
		CredPath: filepath.Join(t.TempDir(), "credentials.json"),
		OpenURL: func(authURL string) error {
			go func() {
				response, err := http.Get(authURL)
				if err != nil {
					t.Errorf("open authorize URL: %v", err)
					return
				}
				_ = response.Body.Close()
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewLogin() error = %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := login.RunLoopback(ctx, cliauth.LoopbackOptions{Scope: "mcp.read"}); err != nil {
		t.Fatalf("RunLoopback() error = %v", err)
	}
	issued := assertCLIToken(t, login, issuer)

	host, credentials, err := login.Store.LoadCurrent()
	if err != nil {
		t.Fatalf("LoadCurrent() error = %v", err)
	}
	credentials.ExpiresAt = time.Now().Add(-time.Minute)
	if err := login.Store.SaveHost(host, credentials); err != nil {
		t.Fatalf("SaveHost() error = %v", err)
	}
	if refreshed := assertCLIToken(t, login, issuer); refreshed == issued {
		t.Fatal("the expired access token was not refreshed")
	}
}

// assertCLIToken returns the stored login's access token once /mcp accepts it.
func assertCLIToken(t *testing.T, login *cliauth.Login, issuer string) string {
	t.Helper()

	token, err := login.GetAccessToken(t.Context())
	if err != nil {
		t.Fatalf("GetAccessToken() error = %v", err)
	}
	if wire := testkit.Post(t, issuer+"/mcp", token, "tools/list", nil); wire.StatusCode != http.StatusOK {
		t.Fatalf("tools/list status = %d, want 200; body=%s", wire.StatusCode, wire.Body)
	}
	return token
}

func TestMinimalServerRejectsMissingToken(t *testing.T) {
	handler, err := newHandler()
	if err != nil {
		t.Fatalf("newHandler() error = %v", err)
	}

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1}`)))

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", response.Code)
	}
	authHeader := response.Header().Get("WWW-Authenticate")
	if !strings.Contains(authHeader, `scope="mcp.read"`) {
		t.Fatalf("WWW-Authenticate = %q, want the scope to request", authHeader)
	}
	if !strings.Contains(authHeader, `resource_metadata="http://localhost:8080/.well-known/oauth-protected-resource/mcp"`) {
		t.Fatalf("WWW-Authenticate = %q, want path-specific resource metadata URL", authHeader)
	}

	metadata := httptest.NewRecorder()
	handler.ServeHTTP(metadata, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource/mcp", nil))
	if metadata.Code != http.StatusOK {
		t.Fatalf("protected resource metadata status = %d, want 200", metadata.Code)
	}
	var payload struct {
		ScopesSupported []string `json:"scopes_supported"`
	}
	if err := json.Unmarshal(metadata.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode protected resource metadata: %v", err)
	}
	if strings.Join(payload.ScopesSupported, " ") != "mcp.read" {
		t.Fatalf("scopes_supported = %v, want [mcp.read]", payload.ScopesSupported)
	}
}
