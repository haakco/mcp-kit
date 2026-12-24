package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/haakco/mcp-kit/oauth/storage"
)

// DefaultClientMetadataCacheTTL bounds how long a fetched Client ID Metadata
// Document is reused when the document sets no HTTP cache lifetime.
const DefaultClientMetadataCacheTTL = 5 * time.Minute

// ClientIDMetadataConfig configures server-side resolution of Client ID
// Metadata Documents (SEP-991), where a client_id is an HTTPS URL whose
// document describes the client.
type ClientIDMetadataConfig struct {
	// Disabled turns the feature off, so only clients registered in the
	// consumer's store are accepted.
	Disabled bool

	// HTTPClient overrides the bounded fetch client. When set, the caller owns
	// SSRF protection and redirect policy. A client without a Timeout gets the
	// default one.
	HTTPClient *http.Client

	// AllowLoopback permits plain-HTTP client IDs on loopback for local
	// development. Other special-use addresses stay blocked. Never enable it in
	// production.
	AllowLoopback bool

	// CacheTTL is how long a document without an HTTP cache lifetime is used
	// before it is fetched again. Defaults to DefaultClientMetadataCacheTTL. A
	// lifetime from the document's host is kept between 5 minutes and 24 hours.
	CacheTTL time.Duration
}

const grantTypeAuthorizationCode = "authorization_code"

// supportedMetadataGrantTypes are the grant types a resolved client may hold.
// Anything else would widen the client's reach beyond MCP's needs.
var supportedMetadataGrantTypes = []string{grantTypeAuthorizationCode, "refresh_token"}

// errMetadataUnavailable reports that a document's host could not answer for
// now. It says nothing about the document, so the last good copy stays usable.
var errMetadataUnavailable = errors.New("client metadata: document temporarily unavailable")

// supportedMetadataResponseTypes are the response types a metadata document may request.
var supportedMetadataResponseTypes = map[string]struct{}{
	"code": {},
}

// supportedMetadataApplicationTypes are the RFC 7591 application types.
var supportedMetadataApplicationTypes = map[string]struct{}{
	"native": {},
	"web":    {},
}

// clientMetadataDocument is the subset of RFC 7591 client metadata a Client ID
// Metadata Document may carry that affects authorization. Other fields are
// ignored, as RFC 7591 requires.
type clientMetadataDocument struct {
	ClientID                 string   `json:"client_id"`
	ClientName               string   `json:"client_name"`
	RedirectURIs             []string `json:"redirect_uris"`
	GrantTypes               []string `json:"grant_types"`
	ResponseTypes            []string `json:"response_types"`
	TokenEndpointAuthMethod  string   `json:"token_endpoint_auth_method"`
	TokenEndpointAuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	Scope                    string   `json:"scope"`
	ApplicationType          string   `json:"application_type"`
	LogoURI                  string   `json:"logo_uri"`

	// A public document cannot hold a secret, so either field refuses it.
	ClientSecret          json.RawMessage `json:"client_secret"`
	ClientSecretExpiresAt json.RawMessage `json:"client_secret_expires_at"`
}

// ClientMetadataPolicy bounds what a fetched Client ID Metadata Document may
// claim. It mirrors the dynamic client registration policy so a document can
// never widen its own access beyond what the authorization server serves.
type ClientMetadataPolicy struct {
	// Audience is the resource the authorization server serves. Every resolved
	// client is whitelisted for it, matching registered clients.
	Audience string
	// AllowedScopes is the set of scopes the server serves. A document that
	// declares no scope may request all of them.
	AllowedScopes []string
}

// ClientIDMetadataFetcher resolves clients whose client_id is an HTTPS URL by
// fetching and validating the metadata document hosted there.
//
// It implements storage.ClientMetadataResolver. It is safe for concurrent use.
type ClientIDMetadataFetcher struct {
	client        *http.Client
	allowLoopback bool
	cacheTTL      time.Duration
	audience      string
	allowedScopes []string
	allowed       map[string]struct{}
	now           func() time.Time

	cache   *clientMetadataCache
	fetches *sharedMetadataFetches
}

// NewClientIDMetadataFetcher builds a fetcher bounded by policy.
func NewClientIDMetadataFetcher(cfg ClientIDMetadataConfig, policy ClientMetadataPolicy, now func() time.Time) *ClientIDMetadataFetcher {
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = newClientMetadataHTTPClient(cfg.AllowLoopback)
	}
	if cfg.HTTPClient.Timeout <= 0 {
		// A caller without a deadline would otherwise wait for a hung host forever.
		bounded := *cfg.HTTPClient
		bounded.Timeout = clientMetadataFetchTimeout
		cfg.HTTPClient = &bounded
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = DefaultClientMetadataCacheTTL
	}
	if now == nil {
		now = time.Now
	}
	return &ClientIDMetadataFetcher{
		client:        cfg.HTTPClient,
		allowLoopback: cfg.AllowLoopback,
		cacheTTL:      cfg.CacheTTL,
		audience:      policy.Audience,
		allowedScopes: append([]string{}, policy.AllowedScopes...),
		allowed:       scopeSet(policy.AllowedScopes),
		now:           now,
		cache:         newClientMetadataCache(now),
		fetches:       newSharedMetadataFetches(),
	}
}

// ResolveClient fetches and validates the metadata document for clientID.
//
// It returns storage.ErrNotAClientMetadataURL when clientID is not a URL this
// fetcher handles, so a store miss for an ordinary client stays an ordinary
// unknown-client error.
func (f *ClientIDMetadataFetcher) ResolveClient(ctx context.Context, clientID string) (storage.Client, error) {
	if _, ok := clientMetadataURLString(clientID, f.allowLoopback); !ok {
		return storage.Client{}, storage.ErrNotAClientMetadataURL
	}

	if client, ok := f.cache.fresh(clientID); ok {
		return client, nil
	}

	return f.fetches.do(ctx, clientID, f.refresh)
}

// refresh fetches the document again. During an outage it falls back to the
// last good copy; any other failure withdraws that copy.
func (f *ClientIDMetadataFetcher) refresh(ctx context.Context, clientID string) (storage.Client, error) {
	// Another fetch may have finished between the caller's lookup and this one.
	if client, ok := f.cache.fresh(clientID); ok {
		return client, nil
	}

	// Kept here, because other documents may push it out of the cache meanwhile.
	lastGood, hasLastGood := f.cache.lastGood(clientID)
	fetchContext := ctx
	if hasLastGood {
		var cancel context.CancelFunc
		fetchContext, cancel = context.WithTimeout(ctx, clientMetadataRefetchTimeout)
		defer cancel()
	}

	client, lifetime, err := f.load(fetchContext, clientID)
	switch {
	case ctx.Err() != nil:
		// Every caller left, so the result says nothing about the document's host.
		return storage.Client{}, ctx.Err()
	case err == nil:
		f.cache.store(clientID, client, lifetime)
		return client, nil
	case errors.Is(err, errMetadataUnavailable):
		if hasLastGood {
			f.cache.reuse(clientID, lastGood)
			return lastGood.client, nil
		}
	default:
		f.cache.remove(clientID)
	}
	return storage.Client{}, err
}

func (f *ClientIDMetadataFetcher) load(ctx context.Context, clientID string) (storage.Client, time.Duration, error) {
	document, lifetime, err := f.fetch(ctx, clientID)
	if err != nil {
		return storage.Client{}, 0, err
	}
	client, err := f.clientFromDocument(clientID, document)
	return client, lifetime, err
}

// clientMetadataURLString parses rawURL and reports whether it is an acceptable
// client ID metadata URL.
func clientMetadataURLString(rawURL string, allowLoopback bool) (*url.URL, bool) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, false
	}
	return clientMetadataURL(parsed, allowLoopback)
}

// clientMetadataURL reports whether parsed is an acceptable client ID metadata
// URL.
//
// Credentials and fragments are rejected outright: both make the identifier
// ambiguous, and a fragment never reaches the server so the document could not
// prove ownership of it. A root path is rejected because the identifier must
// name a document, not a whole origin.
func clientMetadataURL(parsed *url.URL, allowLoopback bool) (*url.URL, bool) {
	if parsed == nil || parsed.Host == "" {
		return nil, false
	}
	if parsed.User != nil || parsed.Fragment != "" {
		return nil, false
	}
	if parsed.Path == "" || parsed.Path == "/" {
		return nil, false
	}
	switch parsed.Scheme {
	case "https":
		return parsed, true
	case "http":
		if allowLoopback && isLoopbackHost(parsed.Hostname()) {
			return parsed, true
		}
		return nil, false
	default:
		return nil, false
	}
}

func (f *ClientIDMetadataFetcher) fetch(ctx context.Context, clientID string) (clientMetadataDocument, time.Duration, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return clientMetadataDocument{}, 0, fmt.Errorf("client metadata: build request: %w", err)
	}
	request.Header.Set("Accept", "application/json")

	response, err := f.client.Do(request)
	if errors.Is(err, errBlockedTarget) {
		return clientMetadataDocument{}, 0, fmt.Errorf("client metadata: fetch %s: %w", clientID, err)
	}
	if err != nil {
		return clientMetadataDocument{}, 0, fmt.Errorf("%w: fetch %s: %w", errMetadataUnavailable, clientID, err)
	}
	defer func() { _ = response.Body.Close() }()

	if isTemporaryMetadataStatus(response.StatusCode) {
		return clientMetadataDocument{}, 0, fmt.Errorf("%w: %s returned status %d", errMetadataUnavailable, clientID, response.StatusCode)
	}
	if response.StatusCode != http.StatusOK {
		return clientMetadataDocument{}, 0, fmt.Errorf("client metadata: %s returned status %d", clientID, response.StatusCode)
	}

	body, err := io.ReadAll(http.MaxBytesReader(nil, response.Body, clientMetadataMaxBytes))
	var tooLarge *http.MaxBytesError
	if err != nil && !errors.As(err, &tooLarge) {
		return clientMetadataDocument{}, 0, fmt.Errorf("%w: read %s: %w", errMetadataUnavailable, clientID, err)
	}
	if err != nil {
		return clientMetadataDocument{}, 0, fmt.Errorf("client metadata: read %s: %w", clientID, err)
	}
	var document clientMetadataDocument
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&document); err != nil {
		return clientMetadataDocument{}, 0, fmt.Errorf("client metadata: decode %s: %w", clientID, err)
	}

	return document, cacheLifetime(response.Header, f.cacheTTL, f.now()), nil
}

// isTemporaryMetadataStatus reports a status that describes the host, not the
// document. 403 is included because bot protection answers with it.
func isTemporaryMetadataStatus(status int) bool {
	return status == http.StatusForbidden || status == http.StatusTooManyRequests || status >= http.StatusInternalServerError
}

func (f *ClientIDMetadataFetcher) clientFromDocument(clientID string, document clientMetadataDocument) (storage.Client, error) {
	// The document must claim exactly the URL it was served from. Without this
	// check one host could serve metadata for another's client_id.
	if document.ClientID != clientID {
		return storage.Client{}, fmt.Errorf("client metadata: document client_id %q does not match %q", document.ClientID, clientID)
	}
	name := strings.TrimSpace(document.ClientName)
	if name == "" {
		return storage.Client{}, errors.New("client metadata: client_name is required")
	}
	if len(name) > maxClientNameLen {
		name = name[:maxClientNameLen]
	}
	if document.ClientSecret != nil || document.ClientSecretExpiresAt != nil {
		return storage.Client{}, errors.New("client metadata: client_secret and client_secret_expires_at are not allowed in a public document")
	}
	if len(document.RedirectURIs) == 0 {
		return storage.Client{}, errors.New("client metadata: redirect_uris is required")
	}
	for _, uri := range document.RedirectURIs {
		if err := validateRedirectURI(uri); err != nil {
			return storage.Client{}, fmt.Errorf("client metadata: %w", err)
		}
	}
	grantTypes, err := metadataGrantTypes(document.GrantTypes)
	if err != nil {
		return storage.Client{}, err
	}
	if err := validateMetadataResponseTypes(document.ResponseTypes); err != nil {
		return storage.Client{}, err
	}
	if err := validateMetadataApplicationType(document.ApplicationType); err != nil {
		return storage.Client{}, err
	}
	if err := validateMetadataAuthMethod(document.TokenEndpointAuthMethod, document.TokenEndpointAuthMethods); err != nil {
		return storage.Client{}, err
	}
	if err := validateLogoURI(document.LogoURI); err != nil {
		return storage.Client{}, fmt.Errorf("client metadata: %w", err)
	}

	// Scope claims are intersected with what the server serves, so a document
	// cannot widen its own access. A document without a scope claim may request any
	// served scope, and the user still approves what is granted.
	scopes, _, err := normalizeScopesWithDefault(document.Scope, f.allowedScopes, f.allowedScopes, f.allowed)
	if err != nil {
		return storage.Client{}, fmt.Errorf("client metadata: %w", err)
	}

	responseTypes := document.ResponseTypes
	if len(responseTypes) == 0 {
		responseTypes = []string{"code"}
	}

	return storage.Client{
		ID:              clientID,
		Name:            name,
		RedirectURIs:    append([]string{}, document.RedirectURIs...),
		GrantTypes:      grantTypes,
		ResponseTypes:   responseTypes,
		Scopes:          scopes,
		Audience:        f.audienceArguments(),
		IsPublic:        true,
		TokenAuthMethod: authMethodNone,
		LogoURI:         document.LogoURI,
	}, nil
}

func (f *ClientIDMetadataFetcher) audienceArguments() []string {
	if f.audience == "" {
		return nil
	}
	return []string{f.audience}
}

// metadataGrantTypes returns the supported grant types a document claims. Others
// are ignored, because clients list grants they use with other servers. A
// document without a list gets every supported grant type.
func metadataGrantTypes(claimed []string) ([]string, error) {
	if len(claimed) == 0 {
		return slices.Clone(supportedMetadataGrantTypes), nil
	}
	if !slices.Contains(claimed, grantTypeAuthorizationCode) {
		return nil, fmt.Errorf("client metadata: grant_types must include %s", grantTypeAuthorizationCode)
	}
	granted := make([]string, 0, len(supportedMetadataGrantTypes))
	for _, grantType := range supportedMetadataGrantTypes {
		if slices.Contains(claimed, grantType) {
			granted = append(granted, grantType)
		}
	}
	return granted, nil
}

func validateMetadataResponseTypes(responseTypes []string) error {
	for _, responseType := range responseTypes {
		if _, ok := supportedMetadataResponseTypes[responseType]; !ok {
			return fmt.Errorf("client metadata: response type %q is not supported", responseType)
		}
	}
	return nil
}

// validateMetadataApplicationType checks application_type only when supplied.
// It is optional metadata, so rejecting its absence would break clients that
// legitimately omit it.
func validateMetadataApplicationType(applicationType string) error {
	if applicationType == "" {
		return nil
	}
	if _, ok := supportedMetadataApplicationTypes[applicationType]; !ok {
		return fmt.Errorf("client metadata: application_type %q is not supported", applicationType)
	}
	return nil
}

// validateMetadataAuthMethod accepts a document that offers "none", as its
// method or in its list of supported methods. Anyone can fetch the document, so
// it cannot carry a secret, and the kit does not verify signed client assertions.
func validateMetadataAuthMethod(method string, supported []string) error {
	unspecified := method == "" && len(supported) == 0
	if unspecified || method == authMethodNone || slices.Contains(supported, authMethodNone) {
		return nil
	}
	return fmt.Errorf(
		"client metadata: token_endpoint_auth_method %q is not supported: a public document cannot hold a client secret, so it must offer %q",
		method, authMethodNone)
}

// cacheLifetime honours the response's HTTP cache lifetime when present, but
// never below clientMetadataMinLifetime.
func cacheLifetime(header http.Header, fallback time.Duration, now time.Time) time.Duration {
	cacheControl := strings.ToLower(header.Get("Cache-Control"))
	if strings.Contains(cacheControl, "no-store") || strings.Contains(cacheControl, "no-cache") {
		return clientMetadataMinLifetime
	}
	for directive := range strings.SplitSeq(cacheControl, ",") {
		value, ok := strings.CutPrefix(strings.TrimSpace(directive), "max-age=")
		if !ok {
			continue
		}
		lifetime, err := time.ParseDuration(value + "s")
		if err != nil {
			return fallback
		}
		return max(lifetime, clientMetadataMinLifetime)
	}
	if expires, err := http.ParseTime(header.Get("Expires")); err == nil {
		return max(expires.Sub(now), clientMetadataMinLifetime)
	}
	return fallback
}
