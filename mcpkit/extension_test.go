package mcpkit_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/haakco/mcp-kit/mcpkit"
	"github.com/haakco/mcp-kit/testkit"
)

func TestServerDiscoverAdvertisesClientCredentialsExtension(t *testing.T) {
	capabilities := &mcp.ServerCapabilities{}
	capabilities.AddExtension(mcpkit.ExtensionOAuthClientCredentials, nil)
	server := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "1.0.0"}, &mcp.ServerOptions{Capabilities: capabilities})
	httpServer := httptest.NewServer(mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true},
	))
	defer httpServer.Close()

	discovered := testkit.DiscoverURL(t, httpServer.URL, "")
	if _, ok := discovered.Capabilities.Extensions["io.modelcontextprotocol/oauth-client-credentials"]; !ok {
		t.Fatalf("extensions = %v, want the client credentials extension", discovered.Capabilities.Extensions)
	}
}
