# Building a new server on `mcp-kit`

This is the shortest path to a working MCP server on revision **2026-07-28**. It assumes the kit owns transport,
OAuth, discovery, and key rotation, and that you own the SDK `mcp.Server`, its tools, and your user data.

There are no sessions. Clients on earlier revisions, which open with `initialize`, are served on the same endpoint.

## 1. Add the dependency

```bash
go get github.com/haakco/mcp-kit@v0.10.0
go get github.com/modelcontextprotocol/go-sdk@v1.9.1
```

Go 1.27 or newer is required.

## 2. Build the SDK server

The consumer owns the `mcp.Server`. Two settings are not optional:

```go
sdkServer := mcp.NewServer(
    &mcp.Implementation{Name: "my-server", Version: "1.0.0"},
    &mcp.ServerOptions{
        Instructions: "...",
        // Explicit empty capabilities. Without this the SDK advertises the
        // historical default logging capability, which 2026-07-28 deprecated.
        // Tool/resource/prompt capabilities are still inferred from handlers.
        Capabilities: &mcp.ServerCapabilities{},
        // SupportedProtocolVersions stays unset, so clients on earlier
        // revisions are served too.
        // MCP defaults an absent cacheScope to "public". That is wrong for a
        // server that authenticates callers.
        SetCacheable: mcpkit.PrivateCache(mcpkit.DefaultCacheTTL),
    },
)
mcp.AddTool(sdkServer, &mcp.Tool{Name: "hello_world", Description: "Greet."}, handleHello)
```

If your server fronts an API with more than about thirty operations, do not write a tool for each. Register the four
tools of `apitools` over a generated catalogue: see [A whole API behind four tools](../recipes/api-tools.md).

Only override the cache policy for a result you can prove is identical and safe for every caller. `public` on an
authenticated list method leaks one user's view to another.

## 3. Serve it statelessly

```go
handler := mcp.NewStreamableHTTPHandler(
    func(*http.Request) *mcp.Server { return sdkServer },
    &mcp.StreamableHTTPOptions{
        // Mandatory: a non-stateless handler rejects 2026-07-28 outright.
        Stateless: true,
        // A client cancels a 2026-07-28 request by closing it. Without this the
        // tool keeps running.
        PropagateRequestCancellation: true,
    },
)
```

With `Stateless: true`:

- `POST` is the only accepted method; `GET` and `DELETE` return `405` with `Allow: POST`.
- `Mcp-Session-Id` is neither required nor emitted.
- The server cannot make client requests (sampling, elicitation, roots) — there is no live session to answer.

## 4. Wrap it with the kit

Middleware order is fixed: **Origin → Bearer → Envelope → SDK handler**. Origin runs first so a rejected browser origin
never triggers a token lookup, and the Envelope never sees a 401 or 403.

```go
kitServer, err := mcpkit.New(mcpkit.Config{
    Handler:        handler,
    AllowedOrigins: []string{"https://app.example.com"},
    AllowLoopback:  !isProduction, // http://localhost:* and http://127.0.0.1:* origins
    Bearer: mcpkit.BearerConfig{
        Introspector:        provider.OAuth2Provider(),
        TokenValidator:      patValidator,
        ResourceMetadataURL: protectedResourceMetadataURL,
        RequiredScopes:      []string{"mcp.read"},
        ExpectedAudience:    resourceURL,
    },
})
if err != nil {
    return err
}
mux.Handle("/mcp", kitServer.Handler())
```

Never pass `AllowUnauthenticated: true` in production. When it, and only it, disables auth, the kit marks the request
with an explicit sentinel (`oauth.WithAuthDisabled`) rather than leaving scopes empty — the distinction is what keeps
[`AG-03`](../lessons.md) from recurring.

## 5. Mount OAuth and discovery

```go
provider.RegisterRoutes(mux, "/oauth", resolveSubject)

discovery := oidc.NewDiscoveryConfig(issuerURL, []string{"mcp.read"})
discovery.RegisterRoutes(mux, oidc.RouteConfig{
    ResourceURL: resourceURL,
    JWKS:        oidc.JWKSHandler(keyManager),
})
```

`oauth/consent` owns the authorize endpoint's user-facing half: authenticate the browser session, show consent, then
render the redirect. The bare `Provider.AuthorizeHandler` is a demo that grants whatever the resolver returns.

### Clients

The kit has no registration endpoint. A client can sign in if its `client_id` is the URL of a metadata document, which
the kit fetches, or if your `storage.Store` returns it. Create rows for your own CLI and for MCP clients without a
metadata document, for example at startup:

```go
storage.Client{
    ID:              "my-cli",
    Name:            "My CLI",
    RedirectURIs:    []string{"http://127.0.0.1/callback"}, // no port: a loopback redirect matches any port
    GrantTypes:      []string{"authorization_code", "refresh_token"},
    ResponseTypes:   []string{"code"},
    Scopes:          []string{"mcp.read"},
    Audience:        []string{resourceURL},
    IsPublic:        true,
    TokenAuthMethod: "none",
}
```

A CLI built on `cliauth` passes the same ID as `LoginOptions.ClientID`. The ID of a public client is not a secret, so
always ask for consent for a client that redirects to loopback.

### Sign-in without a person

CI and services can sign in with the OAuth client credentials grant. It is off until you set a function that names the
user a client acts as:

```go
oauth.Config{
    // ...
    ClientCredentials: func(ctx context.Context, clientID string) (oauth.Subject, error) {
        owner, err := owners.ActiveOwner(ctx, clientID) // your lookup
        if errors.Is(err, errNoActiveOwner) {
            return oauth.Subject{}, oauth2.ErrUnauthorizedClient
        }
        if err != nil {
            return oauth.Subject{}, fmt.Errorf("find client owner: %w", err)
        }
        return oauth.Subject{ID: owner.ID, Email: owner.Email}, nil
    },
}

discovery.ClientCredentialsSupported = true // before discovery.RegisterRoutes, which copies the config

capabilities := &mcp.ServerCapabilities{} // for mcp.ServerOptions.Capabilities
capabilities.AddExtension(mcpkit.ExtensionOAuthClientCredentials, nil)
```

Create one row for each CI login. Show the secret once and store only its hash:

```go
storage.Client{
    ID:               "ci-" + randomID,
    Name:             "Release pipeline",
    GrantTypes:       []string{"client_credentials"},
    Scopes:           []string{"mcp.read"},
    Audience:         []string{resourceURL}, // required, or the request gets invalid_target
    ClientSecretHash: hash,                  // oauth.HashSecret(secret), with at most 72 bytes
}
```

- The row's `Scopes` are the only limit. `Subject.GrantedScopes` is ignored here. A request for more scopes gets the ones
  the row holds, and one that names none gets them all.
- Public clients, which include every metadata document client, are refused.
- The response has an access token and no refresh token. The client asks again when it expires.
- Your function runs when a token is issued, not when it is used. A deleted row stops live tokens at once, but a disabled
  owner or a narrower scope list does not until they expire. To stop those sooner, check the owner in the `Introspector`
  that you pass to `BearerConfig`.
- Changing a row's secret or grant types does not end its live tokens either. After a leak, delete the row, or change
  the secret and then delete the client's `access_token` sessions.
- Limit the request rate of the token and revocation endpoints. Checking a secret is slow on purpose, and the kit has no
  limit of its own. A client ID is not a secret: these endpoints answer an unknown ID faster than a wrong secret.
- If you require a consent record for each token, exempt these clients. No person approved them.
- Errors other than OAuth errors reach the client as `server_error` without their text, so log them in your function.

## 6. CORS

If a browser client talks to `/mcp`, allow the MCP request headers. Missing any of these breaks the request before your
handler sees it:

```text
Authorization, Content-Type, Accept,
Mcp-Protocol-Version, Mcp-Method, Mcp-Name
```

Add `Mcp-Param-*` only if a tool annotates an input property with `x-mcp-header`. Do **not** expose `Mcp-Session-Id`:
there are no sessions, and advertising the header invites clients to depend on it.

## 7. First probe

Prove discovery and the tool list before anything else. See
[`PR-02`](../lessons.md) for the exact commands. In short: POST `server/discover`, assert `supportedVersions` includes
`2026-07-28` and no `Mcp-Session-Id` response header appears; then POST `tools/list` and check your inventory.

Common failures:

| Symptom | Cause |
|---|---|
| `-32022` | The server does not support the version you sent; `data.supported` lists the ones it does. See [`TQ-04`](../lessons.md). |
| `405` on a request you expected to work | You used `GET` or `DELETE`; stateless serves `POST` only. |
| `-32020` | `Mcp-Method`, `Mcp-Name`, or `Mcp-Protocol-Version` disagrees with the body. |
| `-32602` | `_meta` is missing `protocolVersion` or `clientCapabilities`. |
| `404` with `-32601` | The method was removed (`ping`, `logging/setLevel`, `resources/subscribe`) or is unknown. |
| `cacheScope` is `public` on authenticated results | `SetCacheable` is not set. |

## 8. Conformance

```bash
just conformance-against http://localhost:8080/mcp
```

See [conformance](../conformance.md) for what the suite covers and why the baseline is empty.

## Not in this kit

DPoP, token exchange, mTLS, tasks, and MCP Apps are not implemented and not planned without a concrete consumer need.
Roots, sampling, and logging are deprecated by 2026-07-28; the kit does not advertise them. Multi Round-Trip Requests
are a consumer feature — the kit's own tools do not return `input-required`; `apitools` sends people to an approval page.
