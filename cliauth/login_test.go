package cliauth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/haakco/mcp-kit/cliauth"
)

var osStat = os.Stat

// testClientID holds characters that must reach the server unchanged.
const testClientID = "https://cli.example.test/client.json?v=1&x=a b"

func mustHost(t *testing.T, issuer string) string {
	t.Helper()
	host, err := cliauth.HostFromIssuer(issuer)
	if err != nil {
		t.Fatalf("HostFromIssuer(%q): %v", issuer, err)
	}
	return host
}

type fakeAuthServer struct {
	server      *httptest.Server
	mu          sync.Mutex
	codeIssued  string
	state       string
	pkceChall   string
	accessToken string
	refresh     string
	exchanged   bool
	refreshHits int
	// issOverride replaces the RFC 9207 `iss` the authorize endpoint sends. Empty
	// means the server's own URL, which is the correct value.
	issOverride string
	omitIss     bool
	// authorizeError makes the authorize endpoint refuse with this error code.
	authorizeError string
	// metadata overrides fields of the metadata document; nil removes a field.
	metadata map[string]any
	// authorizeQuery, tokenForms and revokeForms record what the client sent.
	authorizeQuery url.Values
	tokenForms     []url.Values
	revokeForms    []url.Values
}

func newFakeAuthServer(t *testing.T) *fakeAuthServer {
	t.Helper()
	f := &fakeAuthServer{
		codeIssued:  "auth-code-xyz",
		accessToken: "access-token-1",
		refresh:     "refresh-token-1",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		document := map[string]any{
			"issuer":                           f.server.URL,
			"authorization_endpoint":           f.server.URL + "/oauth/authorize",
			"token_endpoint":                   f.server.URL + "/oauth/token",
			"revocation_endpoint":              f.server.URL + "/oauth/revoke",
			"code_challenge_methods_supported": []string{"S256"},
			"authorization_response_iss_parameter_supported": true,
		}
		for field, value := range f.metadata {
			document[field] = value
			if value == nil {
				delete(document, field)
			}
		}
		if err := json.NewEncoder(w).Encode(document); err != nil {
			t.Errorf("encode metadata response: %v", err)
		}
	})
	mux.HandleFunc("/oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.authorizeQuery = r.URL.Query()
		f.state = r.URL.Query().Get("state")
		f.pkceChall = r.URL.Query().Get("code_challenge")
		redirect := r.URL.Query().Get("redirect_uri")
		iss := f.server.URL
		if f.issOverride != "" {
			iss = f.issOverride
		}
		f.mu.Unlock()
		callback, _ := url.Parse(redirect)
		q := callback.Query()
		if f.authorizeError == "" {
			q.Set("code", f.codeIssued)
		} else {
			q.Set("error", f.authorizeError)
		}
		q.Set("state", f.state)
		if !f.omitIss {
			q.Set("iss", iss)
		}
		callback.RawQuery = q.Encode()
		http.Redirect(w, r, callback.String(), http.StatusFound)
	})
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.tokenForms = append(f.tokenForms, r.PostForm)
		switch r.Form.Get("grant_type") {
		case "authorization_code":
			if r.Form.Get("code") != f.codeIssued {
				http.Error(w, "bad code", http.StatusBadRequest)
				return
			}
			if r.Form.Get("code_verifier") == "" {
				http.Error(w, "pkce required", http.StatusBadRequest)
				return
			}
			f.exchanged = true
			writeTokenJSON(t, w, f.accessToken, f.refresh, 3600)
		case "refresh_token":
			if r.Form.Get("refresh_token") != f.refresh {
				http.Error(w, "bad refresh", http.StatusBadRequest)
				return
			}
			f.refreshHits++
			f.accessToken = "refreshed-access-token-" + fmt.Sprint(f.refreshHits)
			writeTokenJSON(t, w, f.accessToken, f.refresh, 3600)
		default:
			http.Error(w, "unsupported grant", http.StatusBadRequest)
		}
	})
	mux.HandleFunc("/oauth/revoke", func(_ http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse revoke form: %v", err)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.revokeForms = append(f.revokeForms, r.PostForm)
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func writeTokenJSON(t *testing.T, w http.ResponseWriter, access, refresh string, expiresIn int) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]any{
		"access_token":  access,
		"refresh_token": refresh,
		"token_type":    "Bearer",
		"expires_in":    expiresIn,
	}); err != nil {
		t.Errorf("encode token response: %v", err)
	}
}

func newTestLogin(t *testing.T, issuer string) (*cliauth.Login, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "auth.json")
	login, err := cliauth.NewLogin(cliauth.LoginOptions{
		Issuer:   issuer,
		ClientID: testClientID,
		CredPath: path,
	})
	if err != nil {
		t.Fatalf("NewLogin: %v", err)
	}
	return login, path
}

func TestNewLogin_UsesDefaultIssuerScopedStore(t *testing.T) {
	configHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configHome)
	login, err := cliauth.NewLogin(cliauth.LoginOptions{Issuer: "https://skills.example.com/"})
	if err != nil {
		t.Fatalf("NewLogin: %v", err)
	}
	if !strings.HasPrefix(login.Store.Path(), filepath.Join(configHome, "mcp-kit")) {
		t.Fatalf("store path = %q, want under mcp-kit config dir", login.Store.Path())
	}
	if !strings.HasSuffix(login.Store.Path(), "credentials.json") {
		t.Fatalf("store path = %q, want credentials.json", login.Store.Path())
	}
}

func TestNewLogin_UsesOverrideStoreAndOpenURL(t *testing.T) {
	store := cliauth.NewCredStore(filepath.Join(t.TempDir(), "custom.json"))
	openURL := func(string) error { return nil }

	login, err := cliauth.NewLogin(cliauth.LoginOptions{
		Issuer:  "https://skills.example.com",
		Store:   store,
		OpenURL: openURL,
	})
	if err != nil {
		t.Fatalf("NewLogin: %v", err)
	}
	if login.Store != store {
		t.Fatal("NewLogin did not preserve custom store")
	}
	if login.OpenURL == nil {
		t.Fatal("NewLogin did not preserve OpenURL override")
	}
}

func TestLogin_Loopback_HappyPath(t *testing.T) {
	fake := newFakeAuthServer(t)
	login, _ := newTestLogin(t, fake.server.URL)
	login.OpenURL = func(authURL string) error {
		go func() {
			resp, err := http.Get(authURL)
			if err != nil {
				t.Errorf("simulated browser get: %v", err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			if err := resp.Body.Close(); err != nil {
				t.Errorf("close response body: %v", err)
			}
		}()
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := login.RunLoopback(ctx, cliauth.LoopbackOptions{Port: 0, Scope: "skills.read skills.write"}); err != nil {
		t.Fatalf("RunLoopback: %v", err)
	}

	creds, err := login.Store.LoadHost(mustHost(t, fake.server.URL))
	if err != nil {
		t.Fatalf("load creds: %v", err)
	}
	if creds.AccessToken != "access-token-1" {
		t.Fatalf("access_token = %q, want access-token-1", creds.AccessToken)
	}
	if creds.RefreshToken != "refresh-token-1" {
		t.Fatalf("refresh_token = %q, want refresh-token-1", creds.RefreshToken)
	}
	if creds.ClientID != testClientID {
		t.Fatalf("client_id = %q, want %q", creds.ClientID, testClientID)
	}
	if !fake.exchanged {
		t.Fatal("token exchange did not run")
	}
	if fake.pkceChall == "" {
		t.Fatal("PKCE challenge was not sent")
	}
}

// A refresh token kept from an earlier login may belong to another client.
func TestLoginReplacesStoredCredentials(t *testing.T) {
	for name, issued := range map[string]string{"new refresh token": "refresh-token-1", "no refresh token": ""} {
		t.Run(name, func(t *testing.T) {
			fake := newFakeAuthServer(t)
			fake.refresh = issued
			login, _ := newTestLogin(t, fake.server.URL)
			host := mustHost(t, fake.server.URL)
			if err := login.Store.SaveHost(host, cliauth.Credentials{
				Issuer:       fake.server.URL,
				ClientID:     "old-client-id",
				AccessToken:  "old-access-token",
				RefreshToken: "old-refresh-token",
			}); err != nil {
				t.Fatalf("save old credentials: %v", err)
			}

			if err := pasteLogin(t, fake, login); err != nil {
				t.Fatalf("login: %v", err)
			}

			creds, err := login.Store.LoadHost(host)
			if err != nil {
				t.Fatalf("load credentials: %v", err)
			}
			if creds.ClientID != testClientID || creds.AccessToken != "access-token-1" || creds.RefreshToken != issued {
				t.Fatalf("credentials = %+v, want only values from the new login", creds)
			}
		})
	}
}

func TestLoginRequiresClientIDToStart(t *testing.T) {
	fake := newFakeAuthServer(t)
	login, _ := newTestLogin(t, fake.server.URL)
	login.ClientID = ""
	login.OpenURL = func(string) error {
		t.Error("the browser opened without a client ID")
		return nil
	}

	for name, err := range map[string]error{
		"loopback": login.RunLoopback(t.Context(), cliauth.LoopbackOptions{}),
		"paste":    login.RunPasteRedirect(t.Context(), cliauth.PasteOptions{In: strings.NewReader(""), Out: io.Discard}),
	} {
		if err == nil || !strings.Contains(err.Error(), "ClientID is required") {
			t.Errorf("%s error = %v, want a missing ClientID", name, err)
		}
	}
}

// The configured client ID may change between releases of a CLI, but a refresh
// token stays bound to the client it was issued to.
func TestRefreshAndLogoutUseStoredClientID(t *testing.T) {
	for name, configured := range map[string]string{"no configured client": "", "another configured client": "new-client-id"} {
		t.Run(name, func(t *testing.T) {
			fake := newFakeAuthServer(t)
			login, _ := newTestLogin(t, fake.server.URL)
			login.ClientID = configured
			host := mustHost(t, fake.server.URL)
			if err := login.Store.SaveHost(host, cliauth.Credentials{
				Issuer:       fake.server.URL,
				ClientID:     "stored-client-id",
				RefreshToken: "refresh-token-1",
			}); err != nil {
				t.Fatalf("save credentials: %v", err)
			}

			if _, err := login.GetAccessToken(t.Context()); err != nil {
				t.Fatalf("GetAccessToken: %v", err)
			}
			if creds, err := login.Store.LoadHost(host); err != nil || creds.ClientID != "stored-client-id" {
				t.Fatalf("client_id after refresh = %q (error %v), want the stored one", creds.ClientID, err)
			}
			if err := login.Logout(t.Context()); err != nil {
				t.Fatalf("Logout: %v", err)
			}
			if len(fake.tokenForms) != 1 || len(fake.revokeForms) != 1 {
				t.Fatalf("requests = %d token, %d revoke, want one of each", len(fake.tokenForms), len(fake.revokeForms))
			}
			for step, form := range map[string]url.Values{"refresh": fake.tokenForms[0], "revoke": fake.revokeForms[0]} {
				if got := form.Get("client_id"); got != "stored-client-id" {
					t.Errorf("%s client_id = %q, want the stored one", step, got)
				}
			}
		})
	}
}

func TestLogin_Paste_HappyPath(t *testing.T) {
	fake := newFakeAuthServer(t)
	login, _ := newTestLogin(t, fake.server.URL)
	out := &bytes.Buffer{}
	capturedCh := make(chan string, 1)
	login.OpenURL = func(authURL string) error {
		capturedCh <- authURL
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := login.RunPasteRedirect(ctx, cliauth.PasteOptions{
		Port:  8765,
		Scope: "skills.read skills.write",
		In:    newSimulatedPaste(t, capturedCh),
		Out:   out,
	}); err != nil {
		t.Fatalf("RunPasteRedirect: %v", err)
	}
	creds, err := login.Store.LoadHost(mustHost(t, fake.server.URL))
	if err != nil {
		t.Fatalf("load creds: %v", err)
	}
	if creds.AccessToken != "access-token-1" {
		t.Fatalf("access_token = %q", creds.AccessToken)
	}
	if !strings.Contains(out.String(), "Open this URL") {
		t.Fatalf("expected paste prompt in output, got %q", out.String())
	}
}

func TestLogin_Paste_RejectsIssuerMismatchBeforeTokenExchange(t *testing.T) {
	fake := newFakeAuthServer(t)
	fake.issOverride = "https://evil.example.test"
	login, _ := newTestLogin(t, fake.server.URL)
	capturedCh := make(chan string, 1)
	login.OpenURL = func(authURL string) error {
		capturedCh <- authURL
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := login.RunPasteRedirect(ctx, cliauth.PasteOptions{
		Port:  8765,
		Scope: "skills.read",
		In:    newSimulatedPaste(t, capturedCh),
		Out:   &bytes.Buffer{},
	})
	if err == nil {
		t.Fatal("RunPasteRedirect accepted a mismatched iss, want rejection")
	}
	if !strings.Contains(err.Error(), "issuer mismatch") {
		t.Fatalf("error = %v, want an issuer mismatch", err)
	}
	// RFC 9207: the check must happen before the code is redeemed, so a code
	// issued by the wrong authorization server is never exchanged.
	fake.mu.Lock()
	exchanged := fake.exchanged
	fake.mu.Unlock()
	if exchanged {
		t.Fatal("authorization code was exchanged despite the issuer mismatch")
	}
}

func newSimulatedPaste(t *testing.T, capturedCh <-chan string) io.Reader {
	t.Helper()
	pr, pw := io.Pipe()
	go func() {
		defer func() { _ = pw.Close() }()
		var captured string
		select {
		case captured = <-capturedCh:
		case <-time.After(2 * time.Second):
			_ = pw.CloseWithError(fmt.Errorf("authorize URL was never captured"))
			return
		}
		client := &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		resp, err := client.Get(captured)
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		loc := resp.Header.Get("Location")
		if loc == "" {
			_ = pw.CloseWithError(fmt.Errorf("authorize did not redirect: %d", resp.StatusCode))
			return
		}
		if _, err := pw.Write([]byte(loc + "\n")); err != nil {
			t.Errorf("write paste: %v", err)
		}
	}()
	return pr
}

func TestLogin_GetAccessToken_RefreshesExpired(t *testing.T) {
	fake := newFakeAuthServer(t)
	login, _ := newTestLogin(t, fake.server.URL)
	if err := login.Store.SaveHost(mustHost(t, fake.server.URL), cliauth.Credentials{
		Issuer:       fake.server.URL,
		ClientID:     testClientID,
		AccessToken:  "old",
		RefreshToken: "refresh-token-1",
		ExpiresAt:    time.Now().UTC().Add(-time.Minute),
	}); err != nil {
		t.Fatalf("save: %v", err)
	}

	tok, err := login.GetAccessToken(context.Background())
	if err != nil {
		t.Fatalf("GetAccessToken: %v", err)
	}
	if !strings.HasPrefix(tok, "refreshed-access-token-") {
		t.Fatalf("token = %q, expected refreshed", tok)
	}
	if fake.refreshHits != 1 {
		t.Fatalf("refresh hits = %d, want 1", fake.refreshHits)
	}
}

func TestLogin_GetAccessToken_NoRefreshIfFresh(t *testing.T) {
	fake := newFakeAuthServer(t)
	login, _ := newTestLogin(t, fake.server.URL)
	if err := login.Store.SaveHost(mustHost(t, fake.server.URL), cliauth.Credentials{
		Issuer:       fake.server.URL,
		ClientID:     testClientID,
		AccessToken:  "fresh",
		RefreshToken: "refresh-token-1",
		ExpiresAt:    time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatalf("save: %v", err)
	}

	tok, err := login.GetAccessToken(context.Background())
	if err != nil {
		t.Fatalf("GetAccessToken: %v", err)
	}
	if tok != "fresh" {
		t.Fatalf("token = %q, want fresh", tok)
	}
	if fake.refreshHits != 0 {
		t.Fatalf("refresh hits = %d, want 0", fake.refreshHits)
	}
}

func TestLogin_GetAccessToken_ErrNotLoggedIn(t *testing.T) {
	fake := newFakeAuthServer(t)
	login, _ := newTestLogin(t, fake.server.URL)

	_, err := login.GetAccessToken(context.Background())
	if !errors.Is(err, cliauth.ErrNotLoggedIn) {
		t.Fatalf("err = %v, want ErrNotLoggedIn", err)
	}
}

func TestLogin_GetAccessToken_RejectsIssuerMismatch(t *testing.T) {
	fake := newFakeAuthServer(t)
	login, _ := newTestLogin(t, fake.server.URL)
	host := mustHost(t, fake.server.URL)
	if err := login.Store.SaveHost(host, cliauth.Credentials{
		Issuer:       fake.server.URL + "/other",
		ClientID:     testClientID,
		AccessToken:  "wrong-issuer-token",
		RefreshToken: "refresh-token-1",
		ExpiresAt:    time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatalf("save: %v", err)
	}

	_, err := login.GetAccessToken(context.Background())
	if !errors.Is(err, cliauth.ErrNotLoggedIn) {
		t.Fatalf("err = %v, want ErrNotLoggedIn", err)
	}
}

func TestLogin_Logout_DeletesCreds(t *testing.T) {
	fake := newFakeAuthServer(t)
	login, path := newTestLogin(t, fake.server.URL)
	host := mustHost(t, fake.server.URL)
	if err := login.Store.SaveHost(host, cliauth.Credentials{
		Issuer:       fake.server.URL,
		ClientID:     testClientID,
		AccessToken:  "tok",
		RefreshToken: "rt",
	}); err != nil {
		t.Fatalf("save: %v", err)
	}

	if err := login.Logout(context.Background()); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if _, err := login.Store.LoadHost(host); !errors.Is(err, cliauth.ErrNotLoggedIn) {
		t.Fatalf("after logout, load err = %v, want ErrNotLoggedIn", err)
	}
	if _, statErr := osStat(path); statErr == nil {
		t.Fatal("creds file still exists after logout")
	}
}
