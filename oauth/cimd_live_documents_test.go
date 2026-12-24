package oauth_test

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/haakco/mcp-kit/oauth"
)

// TestClientIDMetadataAcceptsPublishedDocuments reads documents saved from
// their client_id URLs on 2026-12-24.
func TestClientIDMetadataAcceptsPublishedDocuments(t *testing.T) {
	codeAndRefresh := []string{"authorization_code", "refresh_token"}
	tests := []struct {
		file         string
		clientID     string
		name         string
		redirectURIs []string
	}{
		{
			"claude-ai.json", "https://claude.ai/oauth/mcp-oauth-client-metadata", "Claude",
			[]string{"https://claude.ai/api/mcp/auth_callback"},
		},
		{
			"claude-code.json", "https://claude.ai/oauth/claude-code-client-metadata", "Claude Code",
			[]string{"http://localhost/callback", "http://127.0.0.1/callback"},
		},
		{
			"chatgpt.json", "https://chatgpt.com/oauth/client.json", "ChatGPT",
			[]string{"https://chatgpt.com/connector_platform_oauth_redirect"},
		},
		{
			"codex.json", "https://chatgpt.com/oauth/codex/client.json", "Codex",
			[]string{"http://127.0.0.1/callback", "http://localhost/callback"},
		},
		{
			"vscode.json", "https://vscode.dev/oauth/client-metadata.json", "Visual Studio Code",
			[]string{"http://127.0.0.1:33418/", "https://vscode.dev/redirect"},
		},
		{
			"opencode.json", "https://opencode.ai/oauth/opencode/client.json", "opencode",
			[]string{"http://127.0.0.1/callback", "http://localhost/callback", "http://127.0.0.1/mcp/oauth/callback"},
		},
		{
			"cursor.json", "https://cursor.com/oauth/mcp-client.json", "Cursor",
			[]string{
				"https://www.cursor.com/agents/mcp/oauth/callback",
				"https://www.cursor.com/bot/mcp/oauth/callback",
				"https://grok.com/connectors-oauth-exchange-code/",
				"http://localhost:8787/callback",
				"http://127.0.0.1:8787/callback",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			body, err := os.ReadFile(filepath.Join("testdata", "client_metadata", tt.file))
			if err != nil {
				t.Fatalf("read saved document: %v", err)
			}
			host := &documentHost{body: string(body)}
			fetcher := newTestFetcher(t, oauth.ClientIDMetadataConfig{HTTPClient: &http.Client{Transport: host}}, nil)

			client, err := fetcher.ResolveClient(t.Context(), tt.clientID)
			if err != nil {
				t.Fatalf("ResolveClient: %v", err)
			}
			if client.ID != tt.clientID || client.Name != tt.name {
				t.Errorf("client = %q (%q), want %q (%q)", client.ID, client.Name, tt.clientID, tt.name)
			}
			if !client.IsPublic || client.TokenAuthMethod != "none" {
				t.Errorf("public = %t, auth method = %q, want a public client", client.IsPublic, client.TokenAuthMethod)
			}
			if !slices.Equal(client.GrantTypes, codeAndRefresh) {
				t.Errorf("grant types = %q, want %q", client.GrantTypes, codeAndRefresh)
			}
			if !slices.Equal(client.ResponseTypes, []string{"code"}) {
				t.Errorf("response types = %q, want code", client.ResponseTypes)
			}
			if !slices.Equal(client.RedirectURIs, tt.redirectURIs) {
				t.Errorf("redirect URIs = %q, want %q", client.RedirectURIs, tt.redirectURIs)
			}
		})
	}
}
