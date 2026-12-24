package cliauth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const defaultScope = "mcp.read"

// LoginOptions configures a CLI OAuth helper.
type LoginOptions struct {
	Issuer string
	// ClientID identifies this CLI to the issuer, which must already know it. It
	// is sent as is. Only a new login needs it: refresh and logout use the client
	// ID stored with the credentials.
	ClientID string
	// Resource is the URL of the MCP server the token is for, as its protected
	// resource metadata names it. MCP requires clients to send it.
	Resource   string
	CredPath   string
	Store      *CredStore
	HTTPClient *http.Client
	OpenURL    func(url string) error
	Endpoints  Endpoints
}

// Endpoints contains OAuth endpoints discovered from the issuer or supplied by callers.
// Any that is empty is looked up in the issuer's metadata. When Authorization and
// Token are both supplied, a failed lookup only means that logout cannot revoke.
type Endpoints struct {
	Authorization string
	Token         string
	Revocation    string
}

// NewLogin returns a Login configured for issuer.
func NewLogin(opts LoginOptions) (*Login, error) {
	if _, err := HostFromIssuer(opts.Issuer); err != nil {
		return nil, err
	}
	store := opts.Store
	if store == nil {
		path := opts.CredPath
		if path == "" {
			var err error
			path, err = DefaultCredPath(opts.Issuer)
			if err != nil {
				return nil, err
			}
		}
		store = NewCredStore(path)
	}
	return &Login{
		Issuer:     strings.TrimRight(opts.Issuer, "/"),
		ClientID:   opts.ClientID,
		Resource:   opts.Resource,
		Store:      store,
		HTTPClient: opts.HTTPClient,
		OpenURL:    opts.OpenURL,
		Endpoints:  opts.Endpoints,
	}, nil
}

// Login orchestrates the OAuth/PKCE flow against an MCP server.
type Login struct {
	Issuer string
	// ClientID is used by a new login; see LoginOptions.ClientID.
	ClientID string
	// Resource is the MCP server URL; see LoginOptions.Resource.
	Resource   string
	Store      *CredStore
	HTTPClient *http.Client
	OpenURL    func(url string) error
	Endpoints  Endpoints

	discovered *serverMetadata
}

// LoopbackOptions configures the auto-browser PKCE loopback flow.
type LoopbackOptions struct {
	Port  int
	Scope string
}

// PasteOptions configures the paste-redirect PKCE flow.
type PasteOptions struct {
	Port  int
	Scope string
	In    io.Reader
	Out   io.Writer
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope,omitempty"`
}

func (l *Login) httpClient() *http.Client {
	if l.HTTPClient != nil {
		return l.HTTPClient
	}
	return http.DefaultClient
}

func (l *Login) openURL(u string) error {
	if l.OpenURL != nil {
		return l.OpenURL(u)
	}
	return openBrowser(u)
}

func (l *Login) endpoints(ctx context.Context) (Endpoints, error) {
	if l.discovered == nil && (!l.Endpoints.canSignIn() || l.Endpoints.Revocation == "") {
		discovered, err := discoverMetadata(ctx, l.httpClient(), l.Issuer)
		switch {
		case err == nil:
			l.discovered = &discovered
			l.Endpoints = l.Endpoints.merge(discovered.endpoints())
		case !l.Endpoints.canSignIn():
			return Endpoints{}, err
		}
	}
	if !l.Endpoints.canSignIn() {
		return Endpoints{}, errors.New("issuer metadata missing required OAuth endpoints")
	}
	if err := l.Endpoints.validate(l.Issuer); err != nil {
		return Endpoints{}, err
	}
	return l.Endpoints, nil
}

// RunLoopback performs the auto-browser PKCE loopback flow.
func (l *Login) RunLoopback(ctx context.Context, opts LoopbackOptions) error {
	scope := normalizeScope(opts.Scope)
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", opts.Port))
	if err != nil {
		return fmt.Errorf("bind callback listener: %w", err)
	}
	defer func() { _ = listener.Close() }()

	port := listener.Addr().(*net.TCPAddr).Port
	authRequest, err := l.prepareAuthRequest(ctx, port, scope)
	if err != nil {
		return err
	}
	resCh, srv := startLoopbackCallback(listener, authRequest.Expected)
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx) //nolint:errcheck // local callback server is already no longer needed
	}()
	if err := l.openURL(authRequest.URL); err != nil {
		fmt.Printf("Open this URL to authorize: %s\n", authRequest.URL)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case r := <-resCh:
		if r.err != nil {
			return r.err
		}
		return l.exchangeAndSave(ctx, exchangeParams{
			ClientID:    authRequest.ClientID,
			RedirectURI: authRequest.RedirectURI,
			Code:        r.code,
			Verifier:    authRequest.Verifier,
			Scope:       scope,
		})
	}
}

// RunPasteRedirect performs a PKCE flow where the user pastes the redirect URL.
func (l *Login) RunPasteRedirect(ctx context.Context, opts PasteOptions) error {
	scope := normalizeScope(opts.Scope)
	if opts.In == nil {
		return errors.New("PasteOptions.In is required")
	}
	if opts.Out == nil {
		return errors.New("PasteOptions.Out is required")
	}
	port := opts.Port
	if port == 0 {
		port = 8765
	}
	authRequest, err := l.prepareAuthRequest(ctx, port, scope)
	if err != nil {
		return err
	}
	if err := writePasteInstructions(opts.Out, authRequest.URL); err != nil {
		return err
	}
	_ = l.openURL(authRequest.URL) //nolint:errcheck // courtesy browser open; paste flow remains usable on failure

	code, err := readPastedRedirect(opts.In, authRequest.Expected)
	if err != nil {
		return err
	}
	return l.exchangeAndSave(ctx, exchangeParams{
		ClientID:    authRequest.ClientID,
		RedirectURI: authRequest.RedirectURI,
		Code:        code,
		Verifier:    authRequest.Verifier,
		Scope:       scope,
	})
}

type authRequest struct {
	ClientID    string
	RedirectURI string
	Expected    expectedResponse
	URL         string
	Verifier    string
}

func (l *Login) prepareAuthRequest(ctx context.Context, port int, scope string) (*authRequest, error) {
	if l.ClientID == "" {
		return nil, errors.New("cliauth: ClientID is required to log in")
	}
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d/callback", port)
	endpoints, err := l.endpoints(ctx)
	if err != nil {
		return nil, err
	}
	pkce, err := newPKCEPair()
	if err != nil {
		return nil, err
	}
	state, err := randomState()
	if err != nil {
		return nil, err
	}
	expected := expectedResponse{state: state, issuer: l.Issuer}
	if l.discovered != nil {
		expected.issuer = l.discovered.Issuer
		expected.issuerRequired = l.discovered.IssuerParameterSupported
	}
	return &authRequest{
		ClientID:    l.ClientID,
		RedirectURI: redirectURI,
		Expected:    expected,
		URL: buildAuthorizeURL(endpoints.Authorization, authorizeParams{
			clientID: l.ClientID, redirectURI: redirectURI, scope: scope, state: state, challenge: pkce.Challenge, resource: l.Resource,
		}),
		Verifier: pkce.Verifier,
	}, nil
}

// GetAccessToken returns a valid access token, refreshing first if needed.
func (l *Login) GetAccessToken(ctx context.Context) (string, error) {
	host, err := HostFromIssuer(l.Issuer)
	if err != nil {
		return "", err
	}
	creds, err := l.Store.LoadHost(host)
	if err != nil {
		return "", err
	}
	if creds.Issuer != l.Issuer {
		return "", ErrNotLoggedIn
	}
	if !creds.NeedsRefresh() {
		return creds.AccessToken, nil
	}
	if creds.RefreshToken == "" {
		return "", errors.New("access token expired and no refresh token available; log in again")
	}
	endpoints, err := l.endpoints(ctx)
	if err != nil {
		return "", err
	}
	tok, err := l.refresh(ctx, endpoints, host, creds)
	if err != nil {
		return "", err
	}
	return tok.AccessToken, nil
}

// Logout removes the stored credentials for l.Issuer's host.
func (l *Login) Logout(ctx context.Context) error {
	host, err := HostFromIssuer(l.Issuer)
	if err != nil {
		return err
	}
	creds, err := l.Store.LoadHost(host)
	if errors.Is(err, ErrNotLoggedIn) {
		return nil
	}
	if err != nil {
		return err
	}
	if creds.Issuer != l.Issuer {
		return nil
	}
	if creds.RefreshToken != "" {
		if endpoints, err := l.endpoints(ctx); err == nil && endpoints.Revocation != "" {
			_ = revokeToken(ctx, l.httpClient(), endpoints.Revocation, creds.ClientID, creds.RefreshToken) //nolint:errcheck // logout proceeds even if server-side revoke fails
		}
	}
	return l.Store.DeleteHost(host)
}

func writePasteInstructions(out io.Writer, authorizeURL string) error {
	lines := []string{
		"Open this URL in any browser:",
		"",
		"    " + authorizeURL,
		"",
		"After approving, paste the full redirect URL here:",
	}
	for _, line := range lines {
		if _, err := fmt.Fprintln(out, line); err != nil {
			return fmt.Errorf("write paste instructions: %w", err)
		}
	}
	return nil
}

type exchangeParams struct {
	ClientID    string
	RedirectURI string
	Code        string
	Verifier    string
	Scope       string
}

func (l *Login) exchangeAndSave(ctx context.Context, p exchangeParams) error {
	host, err := HostFromIssuer(l.Issuer)
	if err != nil {
		return err
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", p.Code)
	form.Set("redirect_uri", p.RedirectURI)
	form.Set("client_id", p.ClientID)
	form.Set("code_verifier", p.Verifier)
	l.setResource(form)

	endpoints, err := l.endpoints(ctx)
	if err != nil {
		return err
	}
	tok, err := postToken(ctx, l.httpClient(), endpoints.Token, form)
	if err != nil {
		return err
	}
	// Nothing is kept from an earlier login: its refresh token may belong to
	// another client.
	stored := Credentials{
		Issuer:       l.Issuer,
		ClientID:     p.ClientID,
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		Scope:        p.Scope,
	}
	if tok.ExpiresIn > 0 {
		stored.ExpiresAt = time.Now().UTC().Add(time.Duration(tok.ExpiresIn) * time.Second)
	}
	return l.Store.SaveHost(host, stored)
}

func (l *Login) refresh(ctx context.Context, endpoints Endpoints, host string, creds Credentials) (*tokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", creds.RefreshToken)
	form.Set("client_id", creds.ClientID)
	l.setResource(form)
	tok, err := postToken(ctx, l.httpClient(), endpoints.Token, form)
	if err != nil {
		return nil, err
	}
	creds.AccessToken = tok.AccessToken
	if tok.RefreshToken != "" {
		creds.RefreshToken = tok.RefreshToken
	}
	if tok.ExpiresIn > 0 {
		creds.ExpiresAt = time.Now().UTC().Add(time.Duration(tok.ExpiresIn) * time.Second)
	}
	if err := l.Store.SaveHost(host, creds); err != nil {
		return nil, err
	}
	return tok, nil
}

// setResource adds the RFC 8707 resource indicator.
func (l *Login) setResource(form url.Values) {
	if l.Resource != "" {
		form.Set("resource", l.Resource)
	}
}

func normalizeScope(scope string) string {
	if strings.TrimSpace(scope) == "" {
		return defaultScope
	}
	return scope
}
