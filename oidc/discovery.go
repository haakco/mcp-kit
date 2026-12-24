// Package oidc serves OAuth/OIDC discovery documents for MCP servers.
package oidc

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
)

const signingAlgorithm = "RS256"

// DiscoveryConfig holds values needed to build discovery documents.
type DiscoveryConfig struct {
	Issuer                string
	ResourceName          string
	ResourceURL           string
	ResourceMetadataURL   string
	AuthorizationEndpoint string
	TokenEndpoint         string
	JWKSEndpoint          string
	RevocationEndpoint    string
	ScopesSupported       []string

	// ClientIDMetadataDocumentSupported advertises SEP-991 Client ID Metadata
	// Document support. NewDiscoveryConfig sets it true because oauth.Provider
	// resolves metadata documents by default; set it false when the provider is
	// built with oauth.ClientIDMetadataConfig{Disabled: true}.
	ClientIDMetadataDocumentSupported bool

	// ClientCredentialsSupported advertises the client credentials grant. Set it
	// when the provider is built with oauth.Config.ClientCredentials, and before
	// calling RegisterRoutes, which copies the config.
	ClientCredentialsSupported bool
}

// ProtectedResourceMetadata is RFC 9728 protected resource metadata.
type ProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	ResourceName           string   `json:"resource_name,omitempty"`
	AuthorizationServers   []string `json:"authorization_servers"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
}

// RouteConfig configures mounted discovery routes.
type RouteConfig struct {
	ResourceURL  string
	ResourceName string
	JWKS         http.Handler
}

// NewDiscoveryConfig builds a discovery config from an issuer URL.
func NewDiscoveryConfig(issuerURL string, scopes []string) DiscoveryConfig {
	issuer := strings.TrimRight(issuerURL, "/")
	return DiscoveryConfig{
		Issuer:                            issuer,
		AuthorizationEndpoint:             issuer + "/oauth/authorize",
		TokenEndpoint:                     issuer + "/oauth/token",
		JWKSEndpoint:                      issuer + "/.well-known/jwks.json",
		RevocationEndpoint:                issuer + "/oauth/revoke",
		ScopesSupported:                   append([]string{}, scopes...),
		ClientIDMetadataDocumentSupported: true,
	}
}

// OpenIDConfiguration returns the OIDC discovery document. The same shape is
// also valid OAuth authorization server metadata for the kit's supported flows.
func (d DiscoveryConfig) OpenIDConfiguration() map[string]any {
	doc := map[string]any{
		"issuer":                                d.Issuer,
		"authorization_endpoint":                d.AuthorizationEndpoint,
		"token_endpoint":                        d.TokenEndpoint,
		"jwks_uri":                              d.JWKSEndpoint,
		"revocation_endpoint":                   d.RevocationEndpoint,
		"response_types_supported":              []string{"code"},
		"response_modes_supported":              []string{"query"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{signingAlgorithm},
		"scopes_supported":                      append([]string{}, d.ScopesSupported...),
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_basic", "client_secret_post"},
		"code_challenge_methods_supported":      []string{"S256"},
		// The authorize handlers add iss (RFC 9207), including to errors.
		"authorization_response_iss_parameter_supported": true,
	}
	if d.ResourceURL != "" {
		doc["resource"] = d.ResourceURL
	}
	if d.ResourceMetadataURL != "" {
		doc["resource_metadata"] = d.ResourceMetadataURL
	}
	if d.ClientCredentialsSupported {
		doc["grant_types_supported"] = []string{"authorization_code", "refresh_token", "client_credentials"}
	}
	if d.ClientIDMetadataDocumentSupported {
		doc["client_id_metadata_document_supported"] = true
	}
	return doc
}

// AuthorizationServerMetadata returns RFC 8414 metadata.
func (d DiscoveryConfig) AuthorizationServerMetadata() map[string]any {
	return d.OpenIDConfiguration()
}

// ProtectedResourceMetadata returns metadata for an MCP protected resource.
func (d DiscoveryConfig) ProtectedResourceMetadata(resourceURL string) ProtectedResourceMetadata {
	return ProtectedResourceMetadata{
		Resource:               strings.TrimRight(resourceURL, "/"),
		ResourceName:           d.ResourceName,
		AuthorizationServers:   []string{d.Issuer},
		BearerMethodsSupported: []string{"header"},
		ScopesSupported:        append([]string{}, d.ScopesSupported...),
	}
}

// OpenIDConfigurationHandler returns a handler for /.well-known/openid-configuration.
func (d DiscoveryConfig) OpenIDConfigurationHandler() http.Handler {
	return jsonHandler(func() any { return d.OpenIDConfiguration() })
}

// AuthorizationServerHandler returns a handler for /.well-known/oauth-authorization-server.
func (d DiscoveryConfig) AuthorizationServerHandler() http.Handler {
	return jsonHandler(func() any { return d.AuthorizationServerMetadata() })
}

// ProtectedResourceHandler returns a handler for /.well-known/oauth-protected-resource.
func (d DiscoveryConfig) ProtectedResourceHandler(resourceURL string) http.Handler {
	return jsonHandler(func() any {
		return d.ProtectedResourceMetadata(resourceURL)
	})
}

// RegisterRoutes mounts discovery routes. If ResourceURL is empty, it uses issuer + "/mcp".
// An issuer with a path is also served at the path-specific forms that MCP
// clients try.
func (d DiscoveryConfig) RegisterRoutes(mux *http.ServeMux, cfg RouteConfig) {
	resourceURL := cfg.ResourceURL
	if resourceURL == "" {
		resourceURL = d.Issuer + "/mcp"
	}
	resourceURL = strings.TrimRight(resourceURL, "/")
	d.ResourceURL = resourceURL
	if metadataURL, err := ProtectedResourceMetadataURLFor(resourceURL); err == nil {
		d.ResourceMetadataURL = metadataURL
	}
	if cfg.ResourceName != "" {
		d.ResourceName = cfg.ResourceName
	}
	mux.Handle("/.well-known/openid-configuration", d.OpenIDConfigurationHandler())
	mux.Handle("/.well-known/oauth-authorization-server", d.AuthorizationServerHandler())
	protectedResourceHandler := d.ProtectedResourceHandler(resourceURL)
	mux.Handle("/.well-known/oauth-protected-resource", protectedResourceHandler)
	if metadataPath, err := ProtectedResourceMetadataPathFor(resourceURL); err == nil && metadataPath != "/.well-known/oauth-protected-resource" {
		mux.Handle(metadataPath, protectedResourceHandler)
	}
	if cfg.JWKS != nil {
		mux.Handle("/.well-known/jwks.json", cfg.JWKS)
	}
	issuer, err := url.Parse(d.Issuer)
	if err != nil || issuer.EscapedPath() == "" {
		return
	}
	issuerPath := issuer.EscapedPath()
	mux.Handle("/.well-known/oauth-authorization-server"+issuerPath, d.AuthorizationServerHandler())
	mux.Handle("/.well-known/openid-configuration"+issuerPath, d.OpenIDConfigurationHandler())
	mux.Handle(issuerPath+"/.well-known/openid-configuration", d.OpenIDConfigurationHandler())
	if cfg.JWKS != nil {
		mux.Handle(issuerPath+"/.well-known/jwks.json", cfg.JWKS)
	}
}

func jsonHandler(build func() any) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(build()); err != nil {
			slog.Error("write discovery response", "error", err)
		}
	})
}
