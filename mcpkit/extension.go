package mcpkit

// ExtensionOAuthClientCredentials names the MCP extension for signing in with
// OAuth client credentials. A server that sets oauth.Config.ClientCredentials
// advertises it in server/discover through its SDK server:
//
//	capabilities := &mcp.ServerCapabilities{}
//	capabilities.AddExtension(mcpkit.ExtensionOAuthClientCredentials, nil)
//	mcp.NewServer(implementation, &mcp.ServerOptions{Capabilities: capabilities})
const ExtensionOAuthClientCredentials = "io.modelcontextprotocol/oauth-client-credentials"
