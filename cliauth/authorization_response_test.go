package cliauth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/haakco/mcp-kit/cliauth"
)

// pasteLogin runs the paste flow against fake.
func pasteLogin(t *testing.T, fake *fakeAuthServer, login *cliauth.Login) error {
	t.Helper()
	capturedCh := make(chan string, 1)
	login.OpenURL = func(authURL string) error {
		capturedCh <- authURL
		return nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	return login.RunPasteRedirect(ctx, cliauth.PasteOptions{
		Port: 8765, Scope: "mcp.read", In: newSimulatedPaste(t, capturedCh), Out: &bytes.Buffer{},
	})
}

// loopbackLogin runs the browser flow against fake and returns the page the
// user sees at the end.
func loopbackLogin(t *testing.T, login *cliauth.Login) (string, error) {
	t.Helper()
	pages := make(chan string, 1)
	opened := false
	login.OpenURL = func(authURL string) error {
		opened = true
		go func() {
			page := ""
			if response, err := http.Get(authURL); err == nil {
				body, _ := io.ReadAll(response.Body)
				_ = response.Body.Close()
				page = string(body)
			}
			pages <- page
		}()
		return nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err := login.RunLoopback(ctx, cliauth.LoopbackOptions{Scope: "mcp.read"})
	if !opened {
		return "", err
	}
	return <-pages, err
}

// TestLoginValidatesAuthorizationResponseIssuer covers the decision table for
// RFC 9207 in MCP 2026-07-28.
func TestLoginValidatesAuthorizationResponseIssuer(t *testing.T) {
	tests := []struct {
		name       string
		advertised any
		omitIss    bool
		iss        func(serverURL string) string
		wantErr    string
	}{
		{name: "advertised and matching", advertised: true},
		{name: "advertised but absent", advertised: true, omitIss: true, wantErr: "has no issuer"},
		{name: "not advertised and absent", advertised: nil, omitIss: true},
		{
			name: "not advertised but different", advertised: nil,
			iss: func(string) string { return "https://evil.example.test" }, wantErr: "issuer mismatch",
		},
		{
			name: "compared without normalization", advertised: true,
			iss: func(serverURL string) string { return serverURL + "/" }, wantErr: "issuer mismatch",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := newFakeAuthServer(t)
			fake.metadata = map[string]any{"authorization_response_iss_parameter_supported": tt.advertised}
			fake.omitIss = tt.omitIss
			if tt.iss != nil {
				fake.issOverride = tt.iss(fake.server.URL)
			}
			login, _ := newTestLogin(t, fake.server.URL)

			err := pasteLogin(t, fake, login)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("login: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
			if len(fake.tokenForms) != 0 {
				t.Fatal("the code was sent to the token endpoint")
			}
		})
	}
}

// TestLoginHidesErrorsFromAnotherIssuer: a client must not act on or show an
// error whose issuer does not match.
func TestLoginHidesErrorsFromAnotherIssuer(t *testing.T) {
	const untrusted = "call_this_number"
	fake := newFakeAuthServer(t)
	fake.authorizeError = untrusted
	fake.issOverride = "https://evil.example.test"

	login, _ := newTestLogin(t, fake.server.URL)
	page, err := loopbackLogin(t, login)
	if err == nil || strings.Contains(err.Error(), untrusted) {
		t.Errorf("loopback error = %v, want an issuer mismatch without the untrusted text", err)
	}
	if strings.Contains(page, untrusted) {
		t.Error("the browser page shows the untrusted error")
	}

	login, _ = newTestLogin(t, fake.server.URL)
	if err := pasteLogin(t, fake, login); err == nil || strings.Contains(err.Error(), untrusted) {
		t.Errorf("paste error = %v, want an issuer mismatch without the untrusted text", err)
	}
}

func TestLoginReportsErrorsFromItsIssuer(t *testing.T) {
	fake := newFakeAuthServer(t)
	fake.authorizeError = "access_denied"
	login, _ := newTestLogin(t, fake.server.URL)

	page, err := loopbackLogin(t, login)
	if err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Errorf("error = %v, want access_denied", err)
	}
	if !strings.Contains(page, "access_denied") {
		t.Error("the browser page does not explain the refusal")
	}
}

func TestLoginRefusesUnusableMetadata(t *testing.T) {
	tests := map[string]map[string]any{
		"issuer of another server": {"issuer": "https://honest.example.test"},
		"no issuer":                {"issuer": nil},
		"no PKCE support":          {"code_challenge_methods_supported": nil},
		"only plain PKCE":          {"code_challenge_methods_supported": []string{"plain"}},
	}
	for name, metadata := range tests {
		t.Run(name, func(t *testing.T) {
			fake := newFakeAuthServer(t)
			fake.metadata = metadata
			login, _ := newTestLogin(t, fake.server.URL)
			opened := false
			login.OpenURL = func(string) error { opened = true; return nil }

			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			if err := login.RunLoopback(ctx, cliauth.LoopbackOptions{}); err == nil {
				t.Fatal("login used the metadata")
			}
			if opened {
				t.Fatal("login started before it checked the metadata")
			}
		})
	}
}

// TestLoginKeepsIssuerRulesOnASecondAttempt covers a paste login after a failed
// browser login, when the endpoints are already known.
func TestLoginKeepsIssuerRulesOnASecondAttempt(t *testing.T) {
	fake := newFakeAuthServer(t)
	fake.omitIss = true
	login, _ := newTestLogin(t, fake.server.URL)
	for range 2 {
		if err := pasteLogin(t, fake, login); err == nil || !strings.Contains(err.Error(), "has no issuer") {
			t.Fatalf("error = %v, want a missing issuer", err)
		}
	}
}

func TestLoginSendsResourceAndClientID(t *testing.T) {
	const resource = "https://mcp.example.test/mcp"
	fake := newFakeAuthServer(t)
	login, _ := newTestLogin(t, fake.server.URL)
	login.Resource = resource
	if err := pasteLogin(t, fake, login); err != nil {
		t.Fatalf("login: %v", err)
	}
	host := mustHost(t, fake.server.URL)
	credentials, err := login.Store.LoadHost(host)
	if err != nil {
		t.Fatalf("load credentials: %v", err)
	}
	credentials.ExpiresAt = time.Now().Add(-time.Minute)
	if err := login.Store.SaveHost(host, credentials); err != nil {
		t.Fatalf("save credentials: %v", err)
	}
	if _, err := login.GetAccessToken(t.Context()); err != nil {
		t.Fatalf("refresh: %v", err)
	}

	if got := fake.authorizeQuery.Get("client_id"); got != testClientID {
		t.Errorf("authorize client_id = %q, want %q", got, testClientID)
	}
	if got := fake.authorizeQuery.Get("resource"); got != resource {
		t.Errorf("authorize resource = %q, want %q", got, resource)
	}
	if len(fake.tokenForms) != 2 {
		t.Fatalf("token requests = %d, want an exchange and a refresh", len(fake.tokenForms))
	}
	for _, form := range fake.tokenForms {
		if got := form.Get("resource"); got != resource {
			t.Errorf("%s resource = %q, want %q", form.Get("grant_type"), got, resource)
		}
		if got := form.Get("client_id"); got != testClientID {
			t.Errorf("%s client_id = %q, want %q", form.Get("grant_type"), got, testClientID)
		}
	}
}

// TestLoginDiscoversMetadataInSpecOrder serves the document only at the last
// place the specification names.
func TestLoginDiscoversMetadataInSpecOrder(t *testing.T) {
	tests := map[string]struct {
		issuerPath string
		want       []string
	}{
		"issuer without a path": {want: []string{
			"/.well-known/oauth-authorization-server",
			"/.well-known/openid-configuration",
		}},
		"issuer with a path": {issuerPath: "/tenant1", want: []string{
			"/.well-known/oauth-authorization-server/tenant1",
			"/.well-known/openid-configuration/tenant1",
			"/tenant1/.well-known/openid-configuration",
		}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var requested []string
			var issuer string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requested = append(requested, r.URL.Path)
				if len(requested) < len(tt.want) {
					http.NotFound(w, r)
					return
				}
				if err := json.NewEncoder(w).Encode(map[string]any{
					"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token",
					"code_challenge_methods_supported": []string{"S256"},
				}); err != nil {
					t.Errorf("encode metadata: %v", err)
				}
			}))
			defer server.Close()
			issuer = server.URL + tt.issuerPath

			login, _ := newTestLogin(t, issuer)
			authorizeURL := ""
			login.OpenURL = func(authURL string) error { authorizeURL = authURL; return nil }
			err := login.RunPasteRedirect(t.Context(), cliauth.PasteOptions{In: strings.NewReader(""), Out: io.Discard})
			if err == nil || !strings.HasPrefix(authorizeURL, issuer+"/authorize?") {
				t.Fatalf("authorize URL = %q (error %v), want discovery to reach authorization", authorizeURL, err)
			}
			if strings.Join(requested, " ") != strings.Join(tt.want, " ") {
				t.Fatalf("requested %v, want %v", requested, tt.want)
			}
		})
	}
}
