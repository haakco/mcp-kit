# mcp-kit

A reusable Go library for building production-grade Model Context Protocol (MCP) servers with OAuth 2.1 authentication, key rotation, audit-ready middleware, and a battle-tested test methodology.

> **Status:** Pre-1.0 (v0.x). API may change. Pin a specific minor version.
>
> **Protocol:** MCP revision **2026-07-28**, served statelessly, beside the earlier revisions the SDK supports. Clients
> that still open with `initialize` keep working. Requires Go 1.27 and MCP Go SDK v1.9.1.

## What it does

`mcp-kit` extracts the cross-cutting concerns common to every MCP server:

- **OAuth 2.1 server** with PKCE, Client ID Metadata Documents (SEP-991), clients that your app creates, an optional client credentials grant for CI and services, refresh-token rotation, and 90-day signing-key rotation with grace window
- **Bearer middleware** that accepts both OAuth-issued JWTs and Personal Access Tokens
- **JSON-RPC envelope rewriter** so the plain-text protocol errors an SDK handler can still emit come out as canonical JSON-RPC envelopes
- **Private-by-default cache policy** (`mcpkit.PrivateCache`) so authenticated results are never marked `public`
- **Origin allowlist** with explicit loopback allowance for browser MCP clients
- **OIDC / OAuth discovery endpoints** (`/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource`, path-specific protected-resource metadata, `/.well-known/jwks.json`)
- **A whole API behind four tools** (`apitools`): search, read, change with a dry run, and approval by a person, over a
  catalogue of your operations. See [the recipe](docs/recipes/api-tools.md)
- **CLI auth helper** (`mcpkit/cliauth`) with browser-based PKCE flow for a client ID that the server knows, and issuer-scoped 0600 file-backed token cache
- **Ent schema mixins** for OAuth tables (`oauth_client`, `oauth_signing_key`, `oauth_authorization_code`, `oauth_access_token`, `oauth_refresh_token`, `personal_access_token`)
- **E2E test methodology** templates with phased dispatch runbook, evidence captures, and lessons-learned IDs

It does **not** ship:

- Domain tools, resources, or prompts — those live in the consumer
- A user table or password store — consumers authenticate browser consent and map subjects themselves
- A permission/RBAC model — consumers enforce tool/resource authorization in their domain layer
- An audit log table — consumers map kit and domain events into their own audit system

## Quickstart

```go
import (
    "net/http"

    "github.com/haakco/mcp-kit/mcpkit"
    "github.com/haakco/mcp-kit/oauth"
    "github.com/haakco/mcp-kit/oauth/consent"
    "github.com/haakco/mcp-kit/oidc"
)

func main() {
    // 1. Construct the OAuth provider using your app's storage + key manager.
    oauthProv, err := oauth.New(oauth.Config{
        Issuer:        "https://my-mcp.example.com",
        Store:         myapp.NewOAuthStore(db),
        KeyManager:    myapp.NewOAuthKeyManager(db),
        AllowedScopes: []string{"mcp.read", "mcp.write"},
    })
    if err != nil { /* handle */ }

    resourceURL := "https://my-mcp.example.com/mcp"
    resourceMetadataURL, err := oauth.ProtectedResourceMetadataURLFor(resourceURL)
    if err != nil { /* handle */ }

    // 2. Build the SDK server and its handler first: the consumer owns identity,
    //    capabilities, and the transport.
    sdkServer := mcp.NewServer(
        &mcp.Implementation{Name: "my-server", Version: "1.0.0"},
        &mcp.ServerOptions{
            Instructions: "...",
            // Explicit empty capabilities: stops the SDK advertising the
            // deprecated default logging capability.
            Capabilities: &mcp.ServerCapabilities{},
            // Authenticated results must not be cached as public.
            SetCacheable: mcpkit.PrivateCache(mcpkit.DefaultCacheTTL),
        },
    )
    // mcp.AddTool(sdkServer, ...)

    // 3. Wrap it with the kit. Middleware order is fixed:
    //    Origin -> Bearer -> Envelope -> SDK handler.
    //    The handler still owns domain authorization and audit: validate scopes,
    //    check RBAC, and emit audit events inside each tool/resource.
    mcpServer, err := mcpkit.New(mcpkit.Config{
        Handler: mcp.NewStreamableHTTPHandler(
            func(*http.Request) *mcp.Server { return sdkServer },
            &mcp.StreamableHTTPOptions{
                Stateless:                    true, // mandatory for 2026-07-28
                PropagateRequestCancellation: true, // closing the request cancels it
            },
        ),
        Bearer: mcpkit.BearerConfig{
            TokenValidator:      myapp.NewPATValidator(db),
            Introspector:        oauthProv.OAuth2Provider(),
            SessionFactory:      oauth.NewEmptySession,
            ResourceMetadataURL: resourceMetadataURL,
            RequiredScopes:      []string{"mcp.read"},
            ExpectedAudience:    resourceURL,
        },
        AllowedOrigins: []string{"https://my-mcp.example.com"},
        AllowLoopback:  isDev,
    })
    if err != nil { /* handle */ }

    // 4. Mount on your HTTP framework.
    mux := http.NewServeMux()
    mux.Handle("/mcp", mcpServer.Handler())
    authorize, err := consent.NewHandler(consent.Config{
        Provider:       oauthProv,
        Authenticator:  myapp.NewAuthenticator(db),
        Renderer:       myapp.NewConsentRenderer(),
        PublicURL:      "https://my-mcp.example.com",
        ApprovalSecret: myapp.OAuthApprovalSecret(), // exactly 32 bytes
        AuditEmitter:   myapp.NewAuditEmitter(db),
    })
    if err != nil { /* handle */ }
    mux.Handle("/oauth/authorize", authorize)
    mux.Handle("/oauth/token", oauthProv.TokenHandler())
    mux.Handle("/oauth/revoke", oauthProv.RevokeHandler())

    discovery := oidc.NewDiscoveryConfig("https://my-mcp.example.com", []string{"mcp.read", "mcp.write"})
    discovery.RegisterRoutes(mux, oidc.RouteConfig{
        ResourceURL: resourceURL,
        JWKS:        oidc.JWKSHandler(myapp.NewOAuthKeyManager(db)),
    })

    http.ListenAndServe(":8080", mux)
}
```

Authentication is not authorization. `mcp-kit` validates bearer tokens, Origin,
metadata, and JSON-RPC envelope behavior. Consumers must still enforce
tool/resource permissions and audit every sensitive domain operation in their
handlers.

### What your server must do

The kit cannot do these for you, and MCP 2026-07-28 expects them:

- Serve the issuer and the MCP endpoint over HTTPS, except on loopback.
- Set `BearerConfig.ExpectedAudience` to the MCP resource URL. Construction fails without it when OAuth is on.
- Allow outbound HTTPS to the hosts of client metadata documents, such as `claude.ai` and `chatgpt.com`. After a first
  successful fetch, sign-ins survive an outage there for up to 24 hours, but not a restart of your server during it.
  If you look up clients yourself, use `Provider.ClientMetadataResolver()`, so that those lookups survive it too.
- Create a client row for each CLI or MCP client that has no metadata document, and give its users the client ID. There
  is no dynamic client registration. See [Clients](docs/migration/new-server.md#clients).
- To let CI or a service sign in without a person, set `oauth.Config.ClientCredentials`. It is off by default. See
  [Sign-in without a person](docs/migration/new-server.md#sign-in-without-a-person).
- Leave `ClientIDMetadataConfig.AllowLoopback` off outside local development. With a custom `HTTPClient` there, you must
  block special-use addresses and redirects yourself.
- Never pass a client's token on to another service. Use your own credentials there.
- Show `PageData.ClientName` **and** `PageData.RedirectHost` on the consent page. If you set your own
  `Content-Security-Policy`, keep `frame-ancestors 'none'`.
- Pass `oauth.Config.AllowedScopes` that include every scope a tool may ask for. Scopes have no hierarchy: `mcp.write`
  does not imply `mcp.read`.
- List in `RequiredScopes` only what every request needs. Check any other scope in the tool that needs it.
- Leave `offline_access` out of `RequiredScopes` and the protected-resource metadata. It is about refresh tokens, not
  the resource.
- Leave `SupportedProtocolVersions` unset, or clients on earlier revisions are refused.
- Set `SetCacheable`. Without it, results are cached as `public`.
- Delete expired OAuth session rows on a schedule. Used refresh tokens are kept until they expire so that reuse is
  recognised.

For the full walkthrough, including the exact server options the protocol
requires, see [docs/migration/new-server.md](docs/migration/new-server.md) and
[docs/recipes/stateless-http.md](docs/recipes/stateless-http.md).

## OAuth Token Lifetimes

By default, `oauth.Config` issues 1-hour access tokens and 30-day rotating refresh tokens. The short access-token lifetime limits the stale-token window when a client keeps sending a token that the server has already invalidated through revocation, database reset, or session cleanup.

For MCP clients using OAuth-backed Streamable HTTP, the standards-based recovery signal is the `WWW-Authenticate` bearer challenge on `401 Unauthorized`. `mcp-kit` includes `resource_metadata`, `error="invalid_token"`, and `error_description` on invalid-token challenges, and publishes protected-resource metadata with `authorization_servers`, `bearer_methods_supported=["header"]`, `resource_name`, and `scopes_supported` when configured. Both `401` challenges and the `403 insufficient_scope` that a token without every `RequiredScopes` entry gets name those scopes in `scope`. Use `oauth.ProtectedResourceMetadataURLFor(resourceURL)` to keep the 401 challenge and discovery documents on the same RFC 9728 path, such as `/.well-known/oauth-protected-resource/mcp` for a `/mcp` resource. Some clients, including observed Codex/rmcp versions, still only refresh proactively from their local expiry timestamp and do not refresh/retry when the server returns `401 invalid_token`; lowering the access-token lifetime reduces that stale window but does not replace client-side 401 recovery.

A used refresh token may be repeated for 30 seconds (`storage.RefreshTokenGracePeriod`), until a token issued for it is used. This keeps clients signed in when they refresh in parallel. Any later repeat revokes every token of that sign-in. The decision is made in your `storage.Store`, so all replicas agree.

## Documentation

- [DESIGN.md](DESIGN.md) — full design rationale, package layout, public API
- [docs/migration/new-server.md](docs/migration/new-server.md) — build a new 2026-07-28 server on the kit
- [docs/recipes/stateless-http.md](docs/recipes/stateless-http.md) — stateless Streamable HTTP, and what it rules out
- [docs/recipes/api-tools.md](docs/recipes/api-tools.md) — offer a large API through four tools instead of one tool per operation
- [docs/conformance.md](docs/conformance.md) — the official conformance gate
- [docs/migration/skills-mcp.md](docs/migration/skills-mcp.md) — migration notes from the donor Skills MCP server
- [docs/migration/vorrent.md](docs/migration/vorrent.md) — migration notes from Vorrent's kit-backed closeout
- [docs/migration/from-mark3labs.md](docs/migration/from-mark3labs.md) — moving a Go MCP server from mark3labs to the official Go SDK
- [docs/cycle-methodology.md](docs/cycle-methodology.md) — the E2E testing protocol
- [docs/lessons.md](docs/lessons.md) — reusable MCP OAuth, JSON-RPC, and transport lessons
- [docs/dispatch-runbook-template.md](docs/dispatch-runbook-template.md) — live-client runbook template for consumers
- [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md)

## Status

| Phase | Status |
|---|---|
| Design | ✅ — see [DESIGN.md](DESIGN.md) |
| v0.1.0 spike — package skeletons + envelope middleware | ✅ Complete |
| v0.2.0 — OAuth core extracted from skills-mcp | ✅ Complete |
| v0.3.0 — skills-mcp migrated to kit | ✅ Complete |
| v0.4.0 — Vorrent migrated to kit | ✅ Complete |
| v0.5.x — consent helpers, OAuth/PAT scope targeting, cache + discovery hardening | ✅ Complete |
| v0.6.0 — MCP 2026-07-28 migration (stateless, CIMD, conformance gate) | 🔄 Kit complete; consumer rollout in progress |
| v1.0.0 — stable | Planned; deferred until the consumers have operated on the new wire |

## License

MIT — see [LICENSE](LICENSE).
