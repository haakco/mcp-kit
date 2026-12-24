package oidc_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/haakco/mcp-kit/oidc"
)

func TestProtectedResourceMetadataURLFor(t *testing.T) {
	tests := []struct {
		name     string
		resource string
		want     string
	}{
		{
			name:     "origin only",
			resource: "https://mcp.example.test",
			want:     "https://mcp.example.test/.well-known/oauth-protected-resource",
		},
		{
			name:     "mcp path",
			resource: "https://mcp.example.test/mcp",
			want:     "https://mcp.example.test/.well-known/oauth-protected-resource/mcp",
		},
		{
			name:     "nested path",
			resource: "https://mcp.example.test/api/mcp",
			want:     "https://mcp.example.test/.well-known/oauth-protected-resource/api/mcp",
		},
		{
			name:     "escaped path",
			resource: "https://mcp.example.test/api/%E2%9C%93",
			want:     "https://mcp.example.test/.well-known/oauth-protected-resource/api/%E2%9C%93",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := oidc.ProtectedResourceMetadataURLFor(tt.resource)
			if err != nil {
				t.Fatalf("ProtectedResourceMetadataURLFor() error = %v", err)
			}
			if got != tt.want {
				t.Fatalf("url = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestProtectedResourceMetadataURLForRejectsQueryAndFragment(t *testing.T) {
	for _, resource := range []string{
		"https://mcp.example.test/mcp?tenant=a",
		"https://mcp.example.test/mcp#fragment",
	} {
		t.Run(resource, func(t *testing.T) {
			if _, err := oidc.ProtectedResourceMetadataURLFor(resource); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestDiscoveryAuthorizationServersIsIssuerURL(t *testing.T) {
	cfg := oidc.NewDiscoveryConfig("https://auth.example.test/", []string{"mcp.read", "mcp.write"})
	doc := cfg.ProtectedResourceMetadata("https://auth.example.test/mcp")

	if !reflect.DeepEqual(doc.AuthorizationServers, []string{"https://auth.example.test"}) {
		t.Fatalf("authorization_servers = %#v, want issuer URL", doc.AuthorizationServers)
	}
}

func TestDiscoveryAllAdvertisedScopesPresent(t *testing.T) {
	scopes := []string{"openid", "mcp.read", "mcp.write", "offline_access"}
	cfg := oidc.NewDiscoveryConfig("https://auth.example.test", scopes)

	openidDoc := cfg.OpenIDConfiguration()
	if got := openidDoc["scopes_supported"]; !reflect.DeepEqual(got, scopes) {
		t.Fatalf("openid scopes_supported = %#v, want %#v", got, scopes)
	}

	resourceDoc := cfg.ProtectedResourceMetadata("https://auth.example.test/mcp")
	if !reflect.DeepEqual(resourceDoc.ScopesSupported, scopes) {
		t.Fatalf("protected resource scopes_supported = %#v, want %#v", resourceDoc.ScopesSupported, scopes)
	}
}

func TestDiscoveryProtectedResourceMetadataIncludesResourceName(t *testing.T) {
	cfg := oidc.NewDiscoveryConfig("https://auth.example.test", []string{"mcp.read"})
	cfg.ResourceName = "HaakCo MCP"

	doc := cfg.ProtectedResourceMetadata("https://auth.example.test/mcp")

	if doc.ResourceName != "HaakCo MCP" {
		t.Fatalf("resource_name = %q, want HaakCo MCP", doc.ResourceName)
	}
}

func TestDiscoveryServesEveryFormForIssuerWithPath(t *testing.T) {
	const issuer = "https://auth.example.test/tenant1"
	mux := http.NewServeMux()
	oidc.NewDiscoveryConfig(issuer, []string{"mcp.read"}).RegisterRoutes(mux, oidc.RouteConfig{
		JWKS: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"keys":"served"}`)) }),
	})

	for _, path := range []string{
		"/.well-known/oauth-authorization-server/tenant1",
		"/.well-known/openid-configuration/tenant1",
		"/tenant1/.well-known/openid-configuration",
	} {
		assertJSONField(t, mux, path, "issuer", issuer)
		assertJSONField(t, mux, path, "jwks_uri", issuer+"/.well-known/jwks.json")
	}
	assertJSONField(t, mux, "/tenant1/.well-known/jwks.json", "keys", "served")
}

func TestDiscoveryAdvertisesIssuerParameter(t *testing.T) {
	doc := oidc.NewDiscoveryConfig("https://auth.example.test", nil).AuthorizationServerMetadata()
	if doc["authorization_response_iss_parameter_supported"] != true {
		t.Fatalf("metadata = %#v, want authorization_response_iss_parameter_supported", doc)
	}
}

func TestDiscoveryOmitsRegistrationEndpoint(t *testing.T) {
	doc := oidc.NewDiscoveryConfig("https://auth.example.test", nil).AuthorizationServerMetadata()
	if endpoint, present := doc["registration_endpoint"]; present {
		t.Fatalf("registration_endpoint = %v, want it absent", endpoint)
	}
}

func TestDiscoveryRegisterRoutes(t *testing.T) {
	cfg := oidc.NewDiscoveryConfig("https://auth.example.test", []string{"mcp.read"})
	mux := http.NewServeMux()
	cfg.RegisterRoutes(mux, oidc.RouteConfig{
		ResourceURL:  "https://auth.example.test/custom-mcp",
		ResourceName: "Custom MCP",
	})

	assertJSONField(t, mux, "/.well-known/oauth-authorization-server", "issuer", "https://auth.example.test")
	assertJSONField(t, mux, "/.well-known/oauth-authorization-server", "resource", "https://auth.example.test/custom-mcp")
	assertJSONField(t, mux, "/.well-known/oauth-authorization-server", "resource_metadata", "https://auth.example.test/.well-known/oauth-protected-resource/custom-mcp")
	assertJSONField(t, mux, "/.well-known/openid-configuration", "jwks_uri", "https://auth.example.test/.well-known/jwks.json")
	assertJSONField(t, mux, "/.well-known/openid-configuration", "resource", "https://auth.example.test/custom-mcp")
	assertJSONField(t, mux, "/.well-known/openid-configuration", "resource_metadata", "https://auth.example.test/.well-known/oauth-protected-resource/custom-mcp")
	assertJSONField(t, mux, "/.well-known/oauth-protected-resource", "resource", "https://auth.example.test/custom-mcp")
	assertJSONField(t, mux, "/.well-known/oauth-protected-resource", "resource_name", "Custom MCP")
	assertJSONField(t, mux, "/.well-known/oauth-protected-resource/custom-mcp", "resource", "https://auth.example.test/custom-mcp")
	assertJSONField(t, mux, "/.well-known/oauth-protected-resource/custom-mcp", "resource_name", "Custom MCP")
}

func TestDiscoveryRejectsNonGET(t *testing.T) {
	cfg := oidc.NewDiscoveryConfig("https://auth.example.test", []string{"mcp.read"})
	response := httptest.NewRecorder()

	cfg.OpenIDConfigurationHandler().ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/.well-known/openid-configuration", nil))

	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", response.Code)
	}
	if response.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("Allow = %q, want GET", response.Header().Get("Allow"))
	}
}

func assertJSONField(t *testing.T, mux *http.ServeMux, path string, key string, want string) {
	t.Helper()

	response := httptest.NewRecorder()
	mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))

	if response.Code != http.StatusOK {
		t.Fatalf("%s status = %d, want 200; body=%s", path, response.Code, response.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode %s response: %v", path, err)
	}
	if payload[key] != want {
		t.Fatalf("%s %s = %#v, want %q", path, key, payload[key], want)
	}
}

// TestDiscoveryAdvertisesClientIDMetadataDocuments guards the SEP-991 contract:
// a server that resolves metadata documents must say so, since the client picks
// how to identify itself from this metadata.
func TestDiscoveryAdvertisesClientIDMetadataDocuments(t *testing.T) {
	config := oidc.NewDiscoveryConfig("https://mcp.example.test", []string{"mcp.read"})

	if !config.ClientIDMetadataDocumentSupported {
		t.Fatal("NewDiscoveryConfig must enable client ID metadata documents by default")
	}
	if got := config.OpenIDConfiguration()["client_id_metadata_document_supported"]; got != true {
		t.Fatalf("client_id_metadata_document_supported = %#v, want true", got)
	}

	config.ClientIDMetadataDocumentSupported = false
	if _, present := config.OpenIDConfiguration()["client_id_metadata_document_supported"]; present {
		t.Fatal("disabling metadata documents must drop the advertisement rather than send false")
	}
}

func TestDiscoveryAdvertisesClientCredentialsOnlyWhenEnabled(t *testing.T) {
	config := oidc.NewDiscoveryConfig("https://mcp.example.test", []string{"mcp.read"})
	for enabled, want := range map[bool][]string{
		false: {"authorization_code", "refresh_token"},
		true:  {"authorization_code", "refresh_token", "client_credentials"},
	} {
		config.ClientCredentialsSupported = enabled
		doc := config.AuthorizationServerMetadata()
		if got := doc["grant_types_supported"]; !reflect.DeepEqual(got, want) {
			t.Errorf("enabled = %t: grant_types_supported = %v, want %v", enabled, got, want)
		}
		// Confidential clients also use these methods with an authorization code.
		methods := []string{"none", "client_secret_basic", "client_secret_post"}
		if got := doc["token_endpoint_auth_methods_supported"]; !reflect.DeepEqual(got, methods) {
			t.Errorf("enabled = %t: token_endpoint_auth_methods_supported = %v, want %v", enabled, got, methods)
		}
	}
}
