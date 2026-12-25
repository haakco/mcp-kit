# Changelog

All notable changes to `mcp-kit` are documented here.

The module is pre-1.0. Breaking API changes are allowed between minor versions and must include migration notes.

## v0.10.0 - 2026-12-25

A server with a large API can offer it through four tools instead of one tool for each operation. Nothing else changes,
and nothing existing has to be migrated.

### Added

- `apitools`: `whoami`, `api_search`, `api_read` and `api_write` over a catalogue of your operations. It checks arguments
  against the contract, shows a change before it is made, asks a person where the catalogue says so, refuses secrets in
  arguments, hides them in answers, and cuts long answers so that every row comes once. You supply the catalogue and a
  `Host`. See [A whole API behind four tools](docs/recipes/api-tools.md), which also has the steps for moving from one
  tool for each operation.
- `wordrank`: in-memory search over short texts, which `api_search` uses.
- Two dependencies: `github.com/santhosh-tekuri/jsonschema/v6` (Apache-2.0) and `github.com/kljensen/snowball` (MIT). Only
  programs that import the new packages link them.

### Changed

- `DESIGN.md`: the kit still ships no domain tools. It may ship general tools over a catalogue that you supply.

## v0.9.0 - 2026-12-24

Dynamic client registration is gone. A client is now known by its metadata document or by a row that your server
creates. CI and services can sign in with client credentials. Read the migration notes before you upgrade: a server that
offers no other way in would lock its clients out.

### Breaking changes

- **OAuth provider.** Removed `oauth.Provider.RegisterHandler`, the `/register` route in `Provider.RegisterRoutes`,
  `oauth.NewRegistrationHandler`, `RegistrationHandler`, `RegistrationConfig`, `ClientRegistrar` and
  `oauth.Config.DefaultScopes`, which only registration used.
- **Storage.** `storage.Store` no longer has `SaveClient`. `storage.MemoryStore` keeps it for tests and examples.
- **Discovery.** Removed `RegistrationEndpoint` from `oidc.DiscoveryConfig` and `oauth.AuthorizationServerMetadataConfig`.
  Metadata no longer has `registration_endpoint`.
- **`cliauth`.** It signs in with a client ID that you configure and never registers one. Removed
  `Endpoints.Registration` and `Credentials.RedirectURIs`.

### Added

- `cliauth.LoginOptions.ClientID` and `cliauth.Login.ClientID`. The value is sent as is. Only starting a login needs it:
  refresh and logout use the client ID stored with the credentials, so existing logins keep working.
- The OAuth client credentials grant, for confidential clients that your server creates. It is off until you set
  `oauth.Config.ClientCredentials`, a `ClientSubjectResolver` that names the user a client acts as. See
  [Sign-in without a person](docs/migration/new-server.md#sign-in-without-a-person).
- `ClientCredentialsSupported` in `oidc.DiscoveryConfig` and `oauth.AuthorizationServerMetadataConfig` advertises the
  grant, and `mcpkit.ExtensionOAuthClientCredentials` names the MCP extension for `server/discover`.

### Security

- A repeated refresh is answered from the `RefreshReplayWindow` cache only for a request with the same client
  credentials. Someone with a used refresh token of a confidential client could get its live tokens without the
  client's secret. Servers that leave the window at zero were not affected.
- `cliauth` no longer follows a redirect from the token or revocation endpoint, which could send the refresh token to
  another host. A redirect from the token endpoint is now an error.
- `oauth.Bearer` refuses refresh tokens. It accepted one in place of an access token until that access token expired.

### Fixed

- The `RefreshReplayWindow` cache drops expired answers at the next refresh. It kept nearly all of them, with
  their tokens, until a restart.
- `cliauth` refreshes a login when the server does not advertise `registration_endpoint`.
- A new `cliauth` login replaces all stored credentials of that host. When the response had no refresh token, it kept
  the old one, which could belong to another client.
- Audit events of the token endpoint name the client when it sends its ID with `client_secret_basic`.

### Migration

1. Create a public client for each CLI you ship. [Clients](docs/migration/new-server.md#clients) shows the fields. Do it
   before users get the new CLI.
2. Set `ClientID` wherever your CLI builds a `cliauth.LoginOptions` or `cliauth.Login` to log in. Without it, a login
   fails before the browser opens.
3. Keep metadata documents on, or create a client row for every MCP client you want to accept.
4. Delete your registration route, its rate limit, and your `SaveClient` if nothing else uses it. Remove
   `DefaultScopes` and `RegistrationEndpoint`.
5. Keep the client rows that registration created. Tokens and refresh tokens refer to them, so deleting them signs
   those users out.
6. Release the server and its CLI together. A CLI built on `cliauth` v0.8.2 or earlier can neither log in nor refresh
   once the server stops advertising `registration_endpoint`.
7. Tell users of MCP clients that support only dynamic registration to configure a client ID or use a personal access
   token.
8. Always ask for consent for a public client that redirects to loopback, because any local program can use its ID.

What each known consumer must change:

| Consumer | Needed before v0.9.0 |
|---|---|
| skills | Create `skills-cli` and use it in both command-line tools. See [its notes](docs/migration/skills-mcp.md) |
| vorrent | Stay on v0.8.x. It runs its own provider and accepts clients only through registration, so it must resolve metadata documents first. See [its notes](docs/migration/vorrent.md) |
| meridian | Stay on v0.8.x. It turns metadata documents off on purpose and mounts `RegisterHandler`. It must create a client for `meridian-mcp`, set `ClientID` there, and decide how other MCP clients get one |
| custd | Nothing. It does not use the OAuth packages |

## v0.8.2 - 2026-12-24

Sign-in with Client ID Metadata Documents works for claude.ai, ChatGPT and VS Code, and survives an outage at the
document's host. No migration is needed, unless your server builds its own `ClientIDMetadataFetcher` (see Added).

### Fixed

- A metadata document may list grant types that the kit does not support, as those of claude.ai, ChatGPT and VS Code
  do. They are ignored, and the client gets only `authorization_code` and `refresh_token`. A list without
  `authorization_code` is still refused.
- A document whose `token_endpoint_auth_methods_supported` includes `none` is accepted as a public client, whatever its
  `token_endpoint_auth_method` says. ChatGPT names `private_key_jwt` there. A document that offers only other methods is
  refused, including one that has the list but no `token_endpoint_auth_method`.
- An outage at a document's host no longer signs its users out. After a network error, `403`, `429` or `5xx`, the last
  good copy is used for up to 24 hours from its last successful fetch, with one new attempt a minute. After any other
  failure, such as `404`, `410`, a blocked address or a document that is no longer valid, the copy is dropped. Copies
  are held in memory, so a restarted server needs the host to answer once.

### Added

- `oauth.Provider.ClientMetadataResolver()` returns the resolver the provider uses, or nil when metadata documents are
  disabled. A server that also looks up clients itself, for example to record consent, should use it in place of a
  second `ClientIDMetadataFetcher`. A second one has its own cache, so approving a sign-in can fail during an outage.

### Changed

- A document is kept for at least 5 minutes, even with `no-store` or `max-age=0`, and fetched again after at most 24
  hours. `ClientIDMetadataConfig.CacheTTL` still sets the time for documents without a cache lifetime.
- The cache still holds 256 documents. When it is full, the least recently used one is removed, not a random one.
- Simultaneous lookups of one document share a single fetch, which ends when the last caller leaves.
- A `ClientIDMetadataConfig.HTTPClient` without a `Timeout` gets one of 5 seconds. When a last good copy exists, a fetch
  is limited to 2 seconds before that copy is used.

## v0.8.1 - 2026-12-24

### Security

- Marking a sign-in's rows inactive now also ends the 30-second refresh-token grace period. A client whose access was
  revoked that way could still refresh within that window. Rows deleted on revocation were not affected.

## v0.8.0 - 2026-12-24

Fixes three OAuth regressions from v0.7.0, closes gaps against MCP 2026-07-28 and updates dependencies. Consumers that
use the kit's OAuth provider or storage on v0.7.0 should upgrade. Read the migration notes first: vorrent and
skills refuse their clients until they change one setting each.

### Security

- Reusing a refresh token now revokes every token of that sign-in, on all replicas. It used to be refused, or answered
  from a cache in one process, while the newer tokens stayed valid. A used token may still be repeated for 30 seconds
  (`storage.RefreshTokenGracePeriod`), until a token issued for it is used, so parallel refreshes keep a client signed
  in. RFC 9700 asks for rotation without a grace period for public clients; this window is a deliberate exception.
- `oauth.Bearer` enforces `RequiredScopes`. It only used them in the challenge text. An OAuth token or PAT without all of
  them gets `403 insufficient_scope` with the scopes and the metadata URL.
- `ExpectedAudience` is required with an `Introspector`. Without it, tokens issued for any resource were accepted.
  `mcpkit.New` returns `oauth.ErrExpectedAudienceRequired`; `oauth.Bearer` panics with it.
- Confidential clients must use PKCE, as public clients already had to.
- Consent pages cannot be framed, and `consent.PageData.RedirectHost` tells the user where approval sends them.
- Client metadata documents are fetched only from public addresses. Shared address space (`100.64.0.0/10`), NAT64,
  benchmarking and the other special-use ranges were reachable. The address is checked on the socket that connects, so
  DNS rebinding cannot bypass it. `ClientIDMetadataConfig.AllowLoopback` still opens loopback, and nothing else, for
  local development.
- Client metadata fetches no longer follow redirects. An open redirect on a client's host could publish another party's
  metadata under that client's identity.
- `cliauth` follows the client rules of MCP 2026-07-28. It refuses metadata that names another issuer or does not
  advertise PKCE, compares `iss` exactly, requires it when the server advertises it, and does not show an error that
  came from another issuer.

### Fixed

- Sessions stored before v0.7.0 can be read again. Their ID-token claims hold dates as text, which the new provider
  could not decode, so existing access tokens got `401` and refreshes and code exchanges got `500`. Expiries are kept,
  never extended, and malformed dates are still refused.
- `entschema` accepts every session type that the storage writes. It refused the two types added in v0.7.0
  (`pkce_challenge_used` and `oidc_nonce_used`), so authorizing with PKCE failed. `storage.SessionTypes()` is now the
  single list.
- Clients can send the RFC 8707 `resource` parameter in token requests. After an authorization that granted it, the code
  exchange and refresh were refused with `invalid_target`. Requested and granted resources are now stored; older rows
  use their granted audience. A resource that was not granted is still refused. A token requested with only `resource`
  also carries it as its audience, so `ExpectedAudience` accepts it.
- Client ID Metadata Documents with extra fields are accepted, such as the one Claude Code publishes. A document without
  `scope` may request every served scope, not only the defaults. `client_name` is now required, and a document that
  carries a client secret is refused. Registered and stored clients without a name keep working.
- A refused legacy `Mcp-Protocol-Version` gets `400` with JSON-RPC `-32022` and the supported versions, not plain text.
- Errors that `mcpmw.Envelope` rewrites keep status `400`. They were sent with `200`.
- Discovery works for an issuer with a path, such as `https://auth.example.com/tenant1`. All three well-known forms and
  the JWKS are served.
- Metadata advertises `authorization_response_iss_parameter_supported`; the kit already sent `iss`. An issuer
  configured with a trailing slash is now sent without it, as discovery publishes it.
- `401` challenges name the `RequiredScopes` in `scope`, and challenges from `RequireScope` and `RequireScopeForTarget`
  carry `resource_metadata`, so clients know what to request and where.
- `cliauth` tries every metadata location that MCP lists, registers as a `native` application, and sends the RFC 8707
  `resource` when `Login.Resource` is set.
- The kit's examples and `testkit` serve earlier MCP revisions again and stop a tool when the client closes the request.

### Changed

- `authelia.com/provider/oauth2` v0.4.7 → v0.4.8:
  - `invalid_client` is answered with `400` instead of `401` when the client did not use the `Authorization` header.
    HTTP Basic failures still get `401` with a challenge, and the JSON error body is unchanged.
  - The authorization-code redirect no longer carries `scope`. Read the granted scopes from the token response.
  - A `code_verifier` sent for a code issued without a `code_challenge` returns `invalid_request`, not `invalid_grant`.
  - A refused `response_mode` returns `invalid_request`; `unsupported_response_mode` and the Go variable
    `oauth2.ErrUnsupportedResponseMode` are gone.
- `github.com/modelcontextprotocol/go-sdk` v1.8.0 → v1.9.1:
  - A server that sets `SupportedProtocolVersions` to only `2026-07-28` now refuses the `initialize` that clients on
    earlier revisions send first, with `400` and `-32022`. Earlier kit documentation told servers to set it. Remove it.
  - Handler errors without a code are sent as `-32603` instead of `0`.
  - `prompts/get` without a required argument returns `-32602` before the prompt handler runs.
  - SSE responses carry a `:` comment after 30 seconds of silence, so slow tool calls survive idle proxies. Tune or
    disable it with `mcp.StreamableHTTPOptions.StreamKeepAlive`.
  - Go clients decode numbers in `CallToolResult.StructuredContent` as `json.Number` instead of `float64`.
  - `MCPGODEBUG` flags that restore the old behaviour are listed in the SDK's v1.9.0 release notes.
- `github.com/go-jose/go-jose/v4` v4.1.6 → v4.1.9, which fixes five security advisories, and `golang.org/x/crypto`
  v0.60.0 → v0.62.0.
- Go toolchain `go1.27.4` → `go1.27.5`, which clears the standard-library `govulncheck` findings.

### Migration

1. Upgrade `mcp-kit`; Go raises the SDK and OAuth provider versions with it.
2. Update tests or clients that expect `401` for `invalid_client` without Basic auth, `scope` on the redirect, JSON-RPC
   error code `0`, or `float64` structured content. Tests that authorize twice need a new PKCE
   `code_challenge` each time: since v0.7.0 the provider refuses one that the client already used.
3. Code that uses `authelia.com/provider/oauth2` directly: a custom `Configurator` must implement several new methods,
   and `OmitRedirectScopeParam` is replaced by `IncludeRedirectScopeParam`. Consumers that pass `*oauth2.Config` need no
   change. Remove uses of `oauth2.ErrUnsupportedResponseMode`.
4. Clients saved outside the kit's registration handlers need the MCP resource URL in `storage.Client.Audience`. The
   provider refuses a `resource` that is not listed there.
5. Consumers with their own provider or session store must store granted resources themselves, and must grant the
   resource as the audience if that is what their verifier checks.
6. Remove `SupportedProtocolVersions: []string{mcpkit.ProtocolVersion}` in the same change as the upgrade. A failing
   test that sends `initialize` shows that real clients would be refused; do not change the test to expect that.
7. Add `PropagateRequestCancellation: true` to `mcp.StreamableHTTPOptions`.
8. Show `PageData.RedirectHost` in your consent renderer.
9. `RefreshReplayWindow` above 30 seconds no longer has an effect.
10. Delete expired OAuth session rows on a schedule, because used refresh tokens now stay until they expire. No schema
    change is needed.
11. List in `RequiredScopes` only what every request needs, such as `mcp.read`, not every scope the server supports.
12. `oauth.ClientMetadataPolicy.DefaultScopes` is gone.
13. Set `cliauth.LoginOptions.Resource`, or `Login.Resource`, to the MCP server URL. Test servers for `cliauth` must
    publish `issuer` and `code_challenge_methods_supported`.
14. If a client's metadata document answers with a redirect, use its final URL as the `client_id`.

What each known consumer must change:

| Consumer | Required scopes | Expected audience | PKCE | Cancellation, revisions and consent |
|---|---|---|---|---|
| custd | Not used | Not used | Not used | Step 7 on all three servers. The admin `/mcp` refuses earlier revisions on purpose; its refusal is now `400` with `-32022`. Take step 6 there to serve them |
| vorrent | Not set, no change | **Must set `ExpectedAudience: resource` in `kitMCPHandler`.** It builds the server per request, so it starts without it but answers every MCP request with `500` | Own provider, already required | Steps 6 and 7 |
| skills | **Must delete `cfg.Bearer.RequiredScopes = challengeScopes(...)` in `ConfigureKitServer`.** It lists every supported scope, so tokens with only `skills.read` would get `403`. Its tools check scopes themselves | Already set | Confidential clients must send PKCE | Steps 6 to 10 and 13. Its replay window of 5 minutes becomes 30 seconds |
| meridian | Not set, no change | Already set | Confidential clients must send PKCE | Steps 7, 8 and 10 |

## v0.7.0 - 2026-12-12

Migrated the OAuth 2.1 provider runtime from the stalled `github.com/ory/fosite` (`v0.49.0`) to `authelia.com/provider/oauth2` (`v0.4.7`), eliminating the transitive `github.com/go-jose/go-jose/v3` dependency and clearing all three `go-jose/v3` Dependabot alerts (`GHSA-mgcc-cww5-fp2q`, `GHSA-4w3g-jfj2-cw2q`, `GHSA-vvm8-gf78-28g4`). Existing `ory_at_`/`ory_rt_`/`ory_ac_` HMAC-SHA512/256 tokens keep their format via `NewHMACCoreStrategy(cfg, "ory_%s_")`.

> **Correction (v0.8.0):** this entry first said that existing tokens remain valid. They do not on v0.7.0, because it
> cannot read sessions stored by earlier releases. Upgrade to v0.8.0 instead.

### Breaking changes

- **OAuth2 provider types moved from `github.com/ory/fosite` to `authelia.com/provider/oauth2`:**
  - `oauth.Provider.OAuth2Provider()` now returns `oauth2.Provider` (was `fosite.OAuth2Provider`).
  - `oauth.TokenIntrospector.IntrospectToken`, `oauth.BearerConfig.SessionFactory`, `oauth.WithScopes`, `oauth.GetScopes`, `oauth.Provider.AddIssuerParameter`, `oauth/consent.ConsentPolicy.AllowsSkip`, `oauth/consent.Handler.CompleteApprove`, `oauth/consent.ClientNameFromRequester`, `oauth/consent.RedirectURLFromResponder`, and `oauth/consent.ArgumentsToStrings` now accept/return `authelia.com/provider/oauth2` types (`oauth2.TokenUse`, `oauth2.Session`, `oauth2.AccessRequester`, `oauth2.AuthorizeRequester`, `oauth2.AuthorizeResponder`, `oauth2.Arguments`, `oauth2.Client`).
  - `oauth.NewSession` and `oauth.NewEmptySession` now return `*authelia.com/provider/oauth2/handler/openid.DefaultSession`.
  - `oauth/storage.Storage` now implements `authelia.com/provider/oauth2` storage interfaces (including `UpdateRefreshTokenSession`, `SetPKCEChallengeUsed`, `SetOpenIDConnectNonceUsed`, and scoped `ClientAssertionJWTValid`/`SetClientAssertionJWT`).

### Migration

1. Replace `github.com/ory/fosite` imports with `authelia.com/provider/oauth2` (and subpackages `compose`, `handler/oauth2`, `handler/openid`, `handler/pkce`, `storage`, `token/jwt`).
2. Update `TokenIntrospector` / `ConsentPolicy` / `BearerConfig.SessionFactory` / `WithScopes` callers to use `authelia.com/provider/oauth2` types.
3. Update custom `oauth2.Client` implementations from `GetHashedSecret() []byte` to `GetClientSecret() oauth2.ClientSecret`, `GetClientSecretPlainText() ([]byte, bool, error)`, and `GetResource() oauth2.Arguments`.

## v0.6.0 - 2026-09-25

MCP revision **2026-07-28** migration. The kit is now modern-only: it targets a single protocol revision, serves
Streamable HTTP statelessly, and carries per-request metadata instead of the retired initialize handshake. This is a
breaking pre-1.0 release.

### Breaking changes

- **Go 1.27 is required** (toolchain `go1.27.1`, pinned in `mise.toml` and CI). Consumers must raise their own `go`
directive; the previous minimum was Go 1.26.
- **`mcpkit.ErrNotImplemented` was removed.** It was a v0.1.0 stub marker and is no longer referenced anywhere.
- **`mcpkit.Config.Implementation` and `mcpkit.Config.Instructions` were removed.** They were never read: consumers
already set identity and instructions on their own `mcp.Server`. Set them on `mcp.NewServer` instead.
- **`testkit.RunHandshake` and `testkit.RunHandshakeURL` were removed.** MCP 2026-07-28 has no handshake. Use
`testkit.Discover` / `testkit.DiscoverURL`, which return a `*mcp.DiscoverResult` instead of a session ID.
- **`testkit.ListTools` / `testkit.ListToolsURL` no longer take a session ID.**
- **`testkit.NewServer` now serves a real SDK server** restricted to `2026-07-28`, stateless, with explicit empty
capabilities and private caching. Its hand-written JSON-RPC fixture is gone. Tests that relied on `initialize`,
`notifications/initialized`, `ping`, or `Mcp-Session-Id` must be rewritten.
- **Authorization responses now carry `iss`** (RFC 9207). `cliauth` rejects a mismatched `iss` before redeeming the
code. An issuer that omits `iss` is still accepted, for compatibility with deployments that predate RFC 9207.
- **Client ID Metadata Documents are resolved by default.** A `client_id` that is an HTTPS URL and is absent from the
consumer's store is fetched and validated. Set `oauth.Config.ClientIDMetadata.Disabled` to keep registration-only
behaviour.
- **Bearer challenges now escape `resource_metadata`.** A metadata URL containing a quote, comma, or backslash no
longer breaks the `WWW-Authenticate` header structure.
- **Dependency majors:** `github.com/go-jose/go-jose/v3` → `v4`, `github.com/modelcontextprotocol/go-sdk` v1.6.1 →
v1.8.0, `golangci-lint` v2.12.2 → v2.14.0, plus current `golang.org/x/*`.
- **Cleared every open Dependabot alert on the module graph.** `google.golang.org/grpc` v1.82.1 → v1.83.1 fixes two
high-severity and one moderate alert; `go.opentelemetry.io/otel` and its OTLP/Zipkin exporters v1.43.0 → v1.46.0 fix
four low-severity alerts. `govulncheck` already reported no reachable vulnerabilities; this clears the alerts that
exist regardless of reachability.

### Migration

1. Raise the consumer module to Go 1.27 and upgrade `github.com/modelcontextprotocol/go-sdk` to v1.8.0.
2. Build the SDK server with `SupportedProtocolVersions: []string{mcpkit.ProtocolVersion}` and
   `Capabilities: &mcp.ServerCapabilities{}` (an explicit empty value stops the SDK advertising historical default
   logging).
3. Serve it with `mcp.NewStreamableHTTPHandler(..., &mcp.StreamableHTTPOptions{Stateless: true})`. Stateless is
   mandatory for 2026-07-28 over Streamable HTTP.
4. Set `SetCacheable: mcpkit.PrivateCache(mcpkit.DefaultCacheTTL)` unless a result is provably identical for every
   caller.
5. Allow `Mcp-Protocol-Version`, `Mcp-Method`, and `Mcp-Name` through CORS, and stop exposing `Mcp-Session-Id`.
6. Delete session/initialize assertions from tests; use `testkit.Discover` and `testkit.ListTools`.

### Added

- `mcpkit.ProtocolVersion` (`"2026-07-28"`), `mcpkit.DefaultCacheTTL`, and `mcpkit.PrivateCache(ttl)` — a ready-made
  `mcp.ServerOptions.SetCacheable` that marks cacheable results `private`. MCP defaults an absent `cacheScope` to
  `public`, which is wrong for any authenticated server.
- `testkit.Post` / `testkit.PostHeaders` / `testkit.Do` / `testkit.Wire` — raw wire-level helpers for asserting the
  transport contract. `Wire.JSON()` unwraps the SSE framing the transport uses by default.
- Server-side Client ID Metadata Document resolution (SEP-991) in `oauth`: `oauth.ClientIDMetadataConfig`,
  `oauth.ClientMetadataPolicy`, and `oauth.ClientIDMetadataFetcher`, plus `storage.ClientMetadataResolver` and
  `storage.Storage.WithClientMetadataResolver`. Fetches are bounded in time, size, and redirects; loopback, private,
  link-local, multicast, and unspecified targets are refused after DNS resolution; the validated address is dialled
  rather than re-resolved; documents are cached with HTTP cache semantics and a bounded in-memory cache.
- `oauth.Provider.AddIssuerParameter` records the RFC 9207 `iss` parameter on authorization responses.
- `oauth.AuthorizationServerMetadataConfig.ClientIDMetadataDocumentSupported` and
  `oidc.DiscoveryConfig.ClientIDMetadataDocumentSupported`, emitted as `client_id_metadata_document_supported`.
- `testkit.contract_test.go` pins the 2026-07-28 transport contract: POST-only stateless serving, absent session
  headers, `-32020`/`-32022`/`-32602` error codes, `resultType`/`ttlMs`/`cacheScope`, deterministic list ordering,
  SEP-2164 missing-resource handling, and draft 2020-12 schemas with local `$ref`.

### Changed

- `oauth/storage.Storage.GetClient` falls back to an optional client metadata resolver after a store miss, so
  registered clients always win. A metadata URL that cannot be resolved reports an invalid client rather than a server
  error, and the fetch failure is not echoed to the caller.
- Bearer challenges escape `resource_metadata` through the same quoting helper used for scope hints.

### Fixed

- `resource_metadata` in `WWW-Authenticate` is now a correctly quoted auth-param; a value containing a quote, comma,
  or backslash previously terminated the header structure early.

### Added

- Refresh-token rotation, replay, and failed-exchange audit events now include a
  non-reversible token fingerprint. Replay events also include rotation time,
  first replay time, replay age/count, configured window, and whether the
  cached response was returned, allowing consumers to measure stale-token use
  without recording token values.
- `oauth.DefaultAccessTokenLifespan` and `oauth.DefaultRefreshTokenLifespan` constants, now used by `oauth.Config` defaults. Access tokens default to 1 hour to limit stale-token windows; refresh tokens default to 30 days and continue to rotate on use.
- `oauth.BearerConfig.RequiredScopes`, which enforces required bearer scopes while preserving `resource_metadata` on 401 challenges and adding `scope="..."` only on 403 insufficient-scope challenges.
- `resource_name` support in OAuth/OIDC protected-resource metadata helpers.
- `oauth.ProtectedResourceMetadataPathFor` / `oauth.ProtectedResourceMetadataURLFor` plus `oidc` re-exports for deriving RFC 9728 path-specific protected-resource metadata URLs from the canonical MCP resource URL.
- `oauth.AuthorizationServerMetadataConfig.Resource` and `ResourceMetadataURL`, emitted as `resource` and `resource_metadata` in OAuth authorization-server metadata when configured.
- `oauth/consent` — production-oriented authorization endpoint helper shared across Go MCP servers, with `Authenticator`, `Renderer`, `ApprovalTokenStore`, `ConsentPolicy`, and `ChallengeProvider` interfaces.
- `oauth/consent/hmacstore` and `oauth/consent/sessionstore` — stock approval-token backends for stateless and session-backed consent flows.
- `oauth/consent/consenttest` — fixtures for in-memory provider setup and canonical consent-handler tests.
- `oauth.Subject.Extra map[string]any` — additive field propagated to OIDC session claims via `oauth.NewSession`.
- `oauth.consent.approved` and `oauth.consent.denied` audit event names for consent decisions.
- `docs/recipes/admin-gate.md` — pattern doc for enforcing admin-only mutations consistently across HTTP API + MCP surfaces. Sourced from skills-mcp Phase 1.5 / Phase 1 validation findings (privilege-escalation bug in the MCP `update_skill` tool path).
- `docs/migration/skills-mcp.md` and plan status updates now record the completed `skills-mcp` donor migration onto kit-owned OAuth/MCP wiring.
- `entschema.OAuthClient` now includes an `audience` JSON field so Ent-backed consumers persist the kit `storage.Client.Audience` contract used by default MCP resource indicators.
- `docs/lessons.md` — added `AG-*` (authz gotchas) and `CG-*` (code-quality gotchas) sections:
  - `AG-01` — cross-surface admin gates must live in the service layer or every handler must enforce.
  - `AG-02` — list/count parity for visibility-filtered endpoints (or pagination totals leak existence).
  - `AG-03` — "no scopes in context" must mean default-deny, not allow; use an explicit `WithAuthDisabled` sentinel.
  - `AG-04` — auth scopes belong on context, not in the actor struct (separates auth state from identity).
  - `CG-01` — silent-error annotations need a concrete reason, not "best-effort".
  - `CG-02` — methods-per-receiver caps catch god-classes early; prefer composition when the cap fires.
  - `CG-03` — atomic commit etiquette for pre-existing test fixes during feature work.

### Changed

- `Provider.AuthorizeHandler` docstring now calls out that it is demo-oriented and points production consumers to `oauth/consent`. Behavior is unchanged.
- OIDC/OAuth discovery metadata now includes `resource`, `resource_metadata`, and `response_modes_supported=["query"]` when route registration knows the protected resource URL.
- `oidc.DiscoveryConfig.RegisterRoutes` now mounts the RFC 9728 path-specific protected-resource metadata route derived from `RouteConfig.ResourceURL`, while keeping the root `/.well-known/oauth-protected-resource` route for compatibility.
- Invalid-token bearer challenges now use the interoperable `Bearer realm="OAuth"` shape and omit `scope`, matching the RFC 6750 examples and keeping scope hints for `insufficient_scope`.

### Fixed

- Bearer challenges now include OAuth `error` and `error_description` auth-params in `WWW-Authenticate`, so clients can classify unauthenticated MCP startup as a login-required OAuth flow instead of a generic transport failure.
- Ent-backed dynamic OAuth clients can now whitelist and round-trip the default MCP audience needed by PKCE authorization.
- OAuth storage now persists refresh-token session rows with the refresh-token expiry instead of reusing the access-token expiry for every session type.

## v0.1.0 - 2026-05-01

Initial reusable MCP server kit surface.

### Added

- JSON-RPC envelope middleware for normalizing SDK protocol errors into canonical JSON-RPC error responses.
- Origin allowlist middleware with explicit loopback development support.
- Initial `audit.Emitter`, `authz.Service`, and `userstore.Store` interfaces for consumer-provided integrations.
- Initial `mcpkit.New` configuration shell for the future Streamable HTTP + OAuth server wrapper.
- Cycle methodology docs, lessons learned, and a dispatch runbook template for real-client MCP validation.

### Notes

- OAuth, CLI auth, Ent mixins, and the testkit are planned for v0.2.x and v0.3.x.
- The current `mcpkit.New` server constructor is intentionally incomplete and returns `ErrNotImplemented`.
