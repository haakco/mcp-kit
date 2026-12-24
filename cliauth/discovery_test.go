package cliauth_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/haakco/mcp-kit/cliauth"
)

func TestLoginRejectsCrossOriginDiscoveredEndpoints(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/oauth-authorization-server" {
			http.NotFound(w, r)
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]any{
			"issuer":                           serverURL(r),
			"code_challenge_methods_supported": []string{"S256"},
			"authorization_endpoint":           "https://evil.example/oauth/authorize",
			"token_endpoint":                   "https://evil.example/oauth/token",
		}); err != nil {
			t.Errorf("encode metadata: %v", err)
		}
	}))
	defer server.Close()

	login, err := cliauth.NewLogin(cliauth.LoginOptions{
		Issuer:   server.URL,
		ClientID: testClientID,
		CredPath: t.TempDir() + "/credentials.json",
	})
	if err != nil {
		t.Fatalf("NewLogin: %v", err)
	}

	if err := login.RunLoopback(context.Background(), cliauth.LoopbackOptions{Port: 0}); err == nil || !strings.Contains(err.Error(), "_endpoint: ") {
		t.Fatalf("error = %v, want cross-origin endpoints refused", err)
	}
}

func TestLoginRejectsNonHTTPDiscoveredEndpoints(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/oauth-authorization-server" {
			http.NotFound(w, r)
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]any{
			"issuer":                           serverURL(r),
			"code_challenge_methods_supported": []string{"S256"},
			"authorization_endpoint":           "javascript:alert(1)",
			"token_endpoint":                   serverURL(r) + "/oauth/token",
		}); err != nil {
			t.Errorf("encode metadata: %v", err)
		}
	}))
	defer server.Close()

	login, err := cliauth.NewLogin(cliauth.LoginOptions{
		Issuer:   server.URL,
		ClientID: testClientID,
		CredPath: t.TempDir() + "/credentials.json",
	})
	if err != nil {
		t.Fatalf("NewLogin: %v", err)
	}

	if err := login.RunLoopback(context.Background(), cliauth.LoopbackOptions{Port: 0}); err == nil || !strings.Contains(err.Error(), "_endpoint: ") {
		t.Fatalf("error = %v, want the non-http endpoint refused", err)
	}
}

func TestLoginRejectsUnsafeCompleteEndpointOverrides(t *testing.T) {
	login, err := cliauth.NewLogin(cliauth.LoginOptions{
		Issuer:   "http://localhost:8899",
		ClientID: testClientID,
		CredPath: t.TempDir() + "/credentials.json",
		Endpoints: cliauth.Endpoints{
			Authorization: "javascript:alert(1)",
			Token:         "https://evil.example/oauth/token",
		},
	})
	if err != nil {
		t.Fatalf("NewLogin: %v", err)
	}

	if err := login.RunLoopback(context.Background(), cliauth.LoopbackOptions{Port: 0}); err == nil || !strings.Contains(err.Error(), "_endpoint: ") {
		t.Fatalf("error = %v, want the unsafe overrides refused", err)
	}
}

func serverURL(r *http.Request) string {
	return "http://" + r.Host
}
