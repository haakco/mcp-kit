package oauth_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/haakco/mcp-kit/oauth/storage"
)

func TestConfidentialClientMustUsePKCE(t *testing.T) {
	const callback = "https://client.example.test/callback"
	store := storage.NewMemoryStore()
	if err := store.SaveClient(t.Context(), storage.Client{
		ID:            "confidential-client",
		RedirectURIs:  []string{callback},
		GrantTypes:    []string{"authorization_code"},
		ResponseTypes: []string{"code"},
		Scopes:        []string{"openid", "mcp.read"},
		Audience:      []string{walkResource},
	}); err != nil {
		t.Fatalf("SaveClient() error = %v", err)
	}
	server := walkServer(t, store, "", true)

	for name, challenge := range map[string]string{"without a challenge": "", "with a challenge": pkceChallenge(legacyVerifier)} {
		t.Run(name, func(t *testing.T) {
			values := url.Values{
				"client_id":     {"confidential-client"},
				"redirect_uri":  {callback},
				"response_type": {"code"},
				"scope":         {"openid mcp.read"},
				"state":         {walkState},
				"action":        {"login"},
				"username":      {"user@example.test"},
				"password":      {"password"},
			}
			if challenge != "" {
				values.Set("code_challenge", challenge)
				values.Set("code_challenge_method", "S256")
			}
			response, err := noRedirectClient().PostForm(server.URL+"/oauth/authorize", values)
			if err != nil {
				t.Fatalf("authorize: %v", err)
			}
			defer func() { _ = response.Body.Close() }()
			location, err := url.Parse(response.Header.Get("Location"))
			if err != nil {
				t.Fatalf("parse location: %v", err)
			}
			if challenge == "" {
				body := readResponseBody(t, response)
				if response.StatusCode != http.StatusBadRequest || !strings.Contains(body, "invalid_request") {
					t.Fatalf("status = %d, body = %s, want 400 invalid_request", response.StatusCode, body)
				}
			} else if response.StatusCode >= http.StatusBadRequest || location.Query().Get("code") == "" {
				t.Fatalf("status = %d, location = %q, want a code; body=%s", response.StatusCode, location, readResponseBody(t, response))
			}
		})
	}
}
