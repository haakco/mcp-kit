package cliauth

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type authorizeParams struct {
	clientID    string
	redirectURI string
	scope       string
	state       string
	challenge   string
	resource    string
}

func buildAuthorizeURL(endpoint string, p authorizeParams) string {
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", p.clientID)
	q.Set("redirect_uri", p.redirectURI)
	q.Set("scope", p.scope)
	q.Set("state", p.state)
	q.Set("code_challenge", p.challenge)
	q.Set("code_challenge_method", "S256")
	if p.resource != "" {
		q.Set("resource", p.resource)
	}
	return endpoint + "?" + q.Encode()
}

// withoutRedirects returns a copy of httpClient that hands back a redirect instead
// of following it. The endpoints were checked to share the issuer's origin, and a
// redirect could carry the credentials in the request to another host.
func withoutRedirects(httpClient *http.Client) *http.Client {
	direct := *httpClient
	direct.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &direct
}

func postToken(ctx context.Context, httpClient *http.Client, endpoint string, form url.Values) (*tokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := withoutRedirects(httpClient).Do(req)
	if err != nil {
		return nil, fmt.Errorf("token request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("token endpoint %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	var tok tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil {
		return nil, fmt.Errorf("decode token: %w", err)
	}
	if tok.AccessToken == "" {
		return nil, errors.New("token endpoint returned empty access_token")
	}
	return &tok, nil
}

func revokeToken(ctx context.Context, httpClient *http.Client, endpoint, clientID, token string) error {
	form := url.Values{}
	form.Set("token", token)
	form.Set("token_type_hint", "refresh_token")
	form.Set("client_id", clientID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := withoutRedirects(httpClient).Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// expectedResponse is what an authorization response must match before anything
// in it is trusted.
type expectedResponse struct {
	state string
	// issuer is compared exactly: MCP forbids normalizing it.
	issuer string
	// issuerRequired is set when the server advertises the RFC 9207 `iss`.
	issuerRequired bool
}

// authorizeError is a refusal that came from the expected issuer.
type authorizeError struct {
	code        string
	description string
}

func (e *authorizeError) Error() string {
	return fmt.Sprintf("authorize error: %s: %s", e.code, e.description)
}

// code returns the authorization code of a valid response. It checks the state
// and issuer before it reads an error, because an error from another issuer
// must not be shown.
func (e expectedResponse) code(q url.Values) (string, error) {
	if q.Get("state") != e.state {
		return "", errors.New("authorization response state mismatch")
	}
	iss := q.Get("iss")
	if iss == "" && e.issuerRequired {
		return "", errors.New("authorization response has no issuer, but the server says it sends one")
	}
	if iss != "" && iss != e.issuer {
		return "", fmt.Errorf("authorization response issuer mismatch: got %q want %q", iss, e.issuer)
	}
	if errCode := q.Get("error"); errCode != "" {
		return "", &authorizeError{code: errCode, description: q.Get("error_description")}
	}
	code := q.Get("code")
	if code == "" {
		return "", errors.New("authorization response has no code")
	}
	return code, nil
}

type loopbackCallbackResult struct {
	code string
	err  error
}

func startLoopbackCallback(listener net.Listener, expected expectedResponse) (<-chan loopbackCallbackResult, *http.Server) {
	resCh := make(chan loopbackCallbackResult, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		code, err := expected.code(r.URL.Query())
		page := callbackSuccessPage
		if err != nil {
			page = callbackErrorPage("invalid_response", "The response did not come from the expected server.")
			if refused, ok := errors.AsType[*authorizeError](err); ok {
				page = callbackErrorPage(refused.code, refused.description)
			}
		}
		_, _ = fmt.Fprint(w, page)
		resCh <- loopbackCallbackResult{code: code, err: err}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("login server serve failed", "error", err)
		}
	}()
	return resCh, srv
}

func readPastedRedirect(in io.Reader, expected expectedResponse) (string, error) {
	scanner := bufio.NewScanner(in)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return "", fmt.Errorf("read paste: %w", err)
		}
		return "", errors.New("no input received")
	}
	pasted := strings.TrimSpace(scanner.Text())
	if pasted == "" {
		return "", errors.New("pasted URL is empty")
	}
	parsed, err := url.Parse(pasted)
	if err != nil {
		return "", fmt.Errorf("parse pasted URL: %w", err)
	}
	return expected.code(parsed.Query())
}

// CallbackPort returns a TCP port from addr when available.
func CallbackPort(addr net.Addr) int {
	if t, ok := addr.(*net.TCPAddr); ok {
		return t.Port
	}
	if _, p, err := net.SplitHostPort(addr.String()); err == nil {
		if n, err := strconv.Atoi(p); err == nil {
			return n
		}
	}
	return 0
}

const callbackSuccessPage = `<!doctype html><html lang="en">
<head><meta charset="utf-8"><title>Authorized</title>
<style>body{font-family:system-ui,sans-serif;max-width:520px;margin:80px auto;padding:0 20px;color:#0f172a}
h1{color:#16a34a}p{color:#475569}</style></head>
<body><h1>Authorized</h1>
<p>You can close this tab and return to the terminal.</p></body></html>`

func callbackErrorPage(code, desc string) string {
	return fmt.Sprintf(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Error</title>
<style>body{font-family:system-ui,sans-serif;max-width:520px;margin:80px auto;padding:0 20px;color:#0f172a}
h1{color:#dc2626}p{color:#475569}</style></head>
<body><h1>Authorization failed</h1>
<p><strong>%s</strong></p><p>%s</p>
<p>Return to the terminal; the CLI has the details.</p></body></html>`, html.EscapeString(code), html.EscapeString(desc))
}
