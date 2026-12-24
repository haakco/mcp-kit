package oauth

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
)

// ProtectedResourceMetadataConfig configures RFC 9728 protected resource metadata.
type ProtectedResourceMetadataConfig struct {
	Resource             string
	ResourceName         string
	AuthorizationServers []string
	ScopesSupported      []string
}

// AuthorizationServerMetadataConfig configures OAuth authorization server metadata.
type AuthorizationServerMetadataConfig struct {
	Issuer                string
	AuthorizationEndpoint string
	TokenEndpoint         string
	Resource              string
	ResourceMetadataURL   string
	ScopesSupported       []string

	// ClientIDMetadataDocumentSupported advertises SEP-991 Client ID Metadata
	// Document support. Set it when the provider resolves metadata documents.
	ClientIDMetadataDocumentSupported bool

	// ClientCredentialsSupported advertises the client credentials grant. Set it
	// when the provider is built with Config.ClientCredentials.
	ClientCredentialsSupported bool
}

type protectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	ResourceName           string   `json:"resource_name,omitempty"`
	AuthorizationServers   []string `json:"authorization_servers"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
}

type authorizationServerMetadata struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	Resource                          string   `json:"resource,omitempty"`
	ResourceMetadataURL               string   `json:"resource_metadata,omitempty"`
	ClientIDMetadataDocumentSupported bool     `json:"client_id_metadata_document_supported,omitempty"`
	IssuerParameterSupported          bool     `json:"authorization_response_iss_parameter_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	ResponseModesSupported            []string `json:"response_modes_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethods          []string `json:"token_endpoint_auth_methods_supported"`
	ScopesSupported                   []string `json:"scopes_supported,omitempty"`
}

// ProtectedResourceMetadataHandler returns an RFC 9728 metadata handler.
func ProtectedResourceMetadataHandler(cfg ProtectedResourceMetadataConfig) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeMetadataError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeMetadataJSON(w, protectedResourceMetadata{
			Resource:               cfg.Resource,
			ResourceName:           cfg.ResourceName,
			AuthorizationServers:   append([]string{}, cfg.AuthorizationServers...),
			BearerMethodsSupported: []string{"header"},
			ScopesSupported:        append([]string{}, cfg.ScopesSupported...),
		})
	})
}

// AuthorizationServerMetadataHandler returns OAuth authorization server metadata.
func AuthorizationServerMetadataHandler(cfg AuthorizationServerMetadataConfig) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeMetadataError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		grantTypes := []string{"authorization_code", "refresh_token"}
		if cfg.ClientCredentialsSupported {
			grantTypes = append(grantTypes, "client_credentials")
		}
		writeMetadataJSON(w, authorizationServerMetadata{
			Issuer:                            strings.TrimRight(cfg.Issuer, "/"),
			AuthorizationEndpoint:             cfg.AuthorizationEndpoint,
			TokenEndpoint:                     cfg.TokenEndpoint,
			Resource:                          cfg.Resource,
			ResourceMetadataURL:               cfg.ResourceMetadataURL,
			ClientIDMetadataDocumentSupported: cfg.ClientIDMetadataDocumentSupported,
			IssuerParameterSupported:          true,
			GrantTypesSupported:               grantTypes,
			ResponseTypesSupported:            []string{"code"},
			ResponseModesSupported:            []string{"query"},
			CodeChallengeMethodsSupported:     []string{"S256"},
			TokenEndpointAuthMethods:          []string{authMethodNone, authMethodClientSecretBasic, authMethodClientSecretPost},
			ScopesSupported:                   append([]string{}, cfg.ScopesSupported...),
		})
	})
}

func writeMetadataJSON(w http.ResponseWriter, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		slog.Error("write oauth metadata response", "error", err)
	}
}

func writeMetadataError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	if _, err := w.Write([]byte(message)); err != nil {
		slog.Error("write oauth metadata error", "error", err)
	}
}
