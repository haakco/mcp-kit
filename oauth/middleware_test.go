package oauth_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/openid"

	"github.com/haakco/mcp-kit/oauth"
)

var errTestResolver = errors.New("resolve target")

type mockIntrospector struct {
	validTokens map[string]*oauth2.AccessRequest
}

func (m *mockIntrospector) IntrospectToken(
	_ context.Context,
	token string,
	_ oauth2.TokenType,
	_ oauth2.Session,
	_ ...string,
) (oauth2.TokenType, oauth2.AccessRequester, error) {
	if request, ok := m.validTokens[token]; ok {
		return oauth2.AccessToken, request, nil
	}
	return "", nil, oauth2.ErrInvalidTokenFormat
}

type mockPATValidator struct {
	mu        sync.Mutex
	result    *oauth.PATAuthResult
	usedIDs   []string
	lastToken string
	used      chan string
}

func (m *mockPATValidator) ValidateAndResolve(_ context.Context, rawToken string) (*oauth.PATAuthResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.lastToken = rawToken
	if m.result == nil {
		return nil, oauth2.ErrInvalidTokenFormat
	}
	return m.result, nil
}

func (m *mockPATValidator) RecordUsage(_ context.Context, tokenID string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.usedIDs = append(m.usedIDs, tokenID)
	if m.used != nil {
		m.used <- tokenID
	}
}

func TestBearerRejects401WithWWWAuthenticate(t *testing.T) {
	middleware := oauth.Bearer(oauth.BearerConfig{
		Introspector:        &mockIntrospector{validTokens: map[string]*oauth2.AccessRequest{}},
		ExpectedAudience:    "https://mcp.example.test/mcp",
		ResourceMetadataURL: "https://mcp.example.test/.well-known/oauth-protected-resource",
		RequiredScopes:      []string{"openid", "mcp.read", "mcp.write"},
	})

	handler := middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("handler was called without a bearer token")
	}))

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/mcp", nil))

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", response.Code)
	}
	authHeader := response.Header().Get("WWW-Authenticate")
	if !strings.Contains(authHeader, "Bearer") {
		t.Fatalf("WWW-Authenticate = %q, want Bearer challenge", authHeader)
	}
	if !strings.Contains(authHeader, "resource_metadata=") {
		t.Fatalf("WWW-Authenticate = %q, want resource metadata URL", authHeader)
	}
	if !strings.Contains(authHeader, `scope="openid mcp.read mcp.write"`) {
		t.Fatalf("WWW-Authenticate = %q, want the scopes to request", authHeader)
	}
	if !strings.Contains(authHeader, `error="invalid_token"`) {
		t.Fatalf("WWW-Authenticate = %q, want invalid_token error", authHeader)
	}
	if !strings.Contains(authHeader, `error_description="Missing or invalid access token"`) {
		t.Fatalf("WWW-Authenticate = %q, want error description", authHeader)
	}
}

func TestBearerInvalidTokenChallengeNamesRequiredScopes(t *testing.T) {
	middleware := oauth.Bearer(oauth.BearerConfig{
		Introspector:        &mockIntrospector{validTokens: map[string]*oauth2.AccessRequest{}},
		ExpectedAudience:    "https://mcp.example.test/mcp",
		ResourceMetadataURL: "https://mcp.example.test/.well-known/oauth-protected-resource",
		RequiredScopes:      []string{"mcp.read", "mcp.write"},
	})

	handler := middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("handler was called with an invalid bearer token")
	}))

	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	request.Header.Set("Authorization", "Bearer stale-token")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", response.Code)
	}
	authHeader := response.Header().Get("WWW-Authenticate")
	if !strings.Contains(authHeader, "resource_metadata=") {
		t.Fatalf("WWW-Authenticate = %q, want resource metadata URL", authHeader)
	}
	if !strings.Contains(authHeader, `scope="mcp.read mcp.write"`) {
		t.Fatalf("WWW-Authenticate = %q, want the scopes to request", authHeader)
	}
	if !strings.Contains(authHeader, `error="invalid_token"`) {
		t.Fatalf("WWW-Authenticate = %q, want invalid_token error", authHeader)
	}
	if !strings.Contains(authHeader, `error_description="Missing or invalid access token"`) {
		t.Fatalf("WWW-Authenticate = %q, want error description", authHeader)
	}
}

func TestBearerAcceptsCaseInsensitiveAuthScheme(t *testing.T) {
	session := openid.NewDefaultSession()
	session.Subject = "user-123"
	session.ExpiresAt = map[oauth2.TokenType]time.Time{oauth2.AccessToken: time.Now().Add(time.Hour)}
	request := oauth2.NewAccessRequest(session)
	request.GrantedScope = oauth2.Arguments{"mcp.read"}
	request.GrantedAudience = oauth2.Arguments{"https://mcp.example.test/mcp"}

	handler := oauth.Bearer(oauth.BearerConfig{
		Introspector:     &mockIntrospector{validTokens: map[string]*oauth2.AccessRequest{"valid-token": request}},
		ExpectedAudience: "https://mcp.example.test/mcp",
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "bearer valid-token")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)

	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", response.Code)
	}
}

func TestBearerAcceptsValidJWT(t *testing.T) {
	session := openid.NewDefaultSession()
	session.Subject = "user-123"
	session.ExpiresAt = map[oauth2.TokenType]time.Time{}
	session.ExpiresAt[oauth2.AccessToken] = time.Now().Add(time.Hour)
	request := oauth2.NewAccessRequest(session)
	request.GrantedScope = oauth2.Arguments{"mcp.read"}
	request.GrantedAudience = oauth2.Arguments{"https://mcp.example.test/mcp"}

	middleware := oauth.Bearer(oauth.BearerConfig{
		Introspector:     &mockIntrospector{validTokens: map[string]*oauth2.AccessRequest{"valid-token": request}},
		Now:              time.Now,
		ExpectedAudience: "https://mcp.example.test/mcp",
	})

	handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := oauth.GetUserID(r.Context()); got != "user-123" {
			t.Fatalf("GetUserID() = %q, want user-123", got)
		}
		if !oauth.GetScopes(r.Context()).Has("mcp.read") {
			t.Fatal("GetScopes() missing mcp.read")
		}
		if got := oauth.GetAuthSource(r.Context()); got != oauth.AuthSourceOAuth2 {
			t.Fatalf("GetAuthSource() = %q, want %q", got, oauth.AuthSourceOAuth2)
		}
		w.WriteHeader(http.StatusOK)
	}))

	requestHTTP := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	requestHTTP.Header.Set("Authorization", "Bearer valid-token")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, requestHTTP)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
}

func TestBearerAcceptsValidPAT(t *testing.T) {
	validator := &mockPATValidator{used: make(chan string, 1), result: &oauth.PATAuthResult{
		UserID:      "user-456",
		TokenID:     "token-789",
		ScopeType:   "workspace",
		ScopeTarget: "workspace-1",
		Scopes:      []string{"mcp.read", "mcp.write"},
	}}
	middleware := oauth.Bearer(oauth.BearerConfig{TokenValidator: validator})

	handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := oauth.GetUserID(r.Context()); got != "user-456" {
			t.Fatalf("GetUserID() = %q, want user-456", got)
		}
		if got := oauth.GetScopeType(r.Context()); got != "workspace" {
			t.Fatalf("GetScopeType() = %q, want workspace", got)
		}
		if got := oauth.GetScopeTarget(r.Context()); got != "workspace-1" {
			t.Fatalf("GetScopeTarget() = %q, want workspace-1", got)
		}
		if got := oauth.GetAuthSource(r.Context()); got != oauth.AuthSourcePAT {
			t.Fatalf("GetAuthSource() = %q, want %q", got, oauth.AuthSourcePAT)
		}
		w.WriteHeader(http.StatusOK)
	}))

	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	request.Header.Set("Authorization", "Bearer pat-secret")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	if validator.lastToken != "pat-secret" {
		t.Fatalf("ValidateAndResolve token = %q, want pat-secret", validator.lastToken)
	}
	select {
	case tokenID := <-validator.used:
		if tokenID != "token-789" {
			t.Fatalf("RecordUsage id = %q, want token-789", tokenID)
		}
	case <-time.After(time.Second):
		t.Fatal("RecordUsage was not called")
	}
}

func TestBearerRejectsInsufficientScope(t *testing.T) {
	middleware := oauth.RequireScope("mcp.write")
	handler := middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("handler was called without required scope")
	}))

	ctx := oauth.WithScopes(context.Background(), oauth2.Arguments{"mcp.read"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/mcp", nil).WithContext(ctx))

	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.Code)
	}
	if !strings.Contains(response.Body.String(), "insufficient_scope") {
		t.Fatalf("body = %q, want insufficient_scope", response.Body.String())
	}
	authHeader := response.Header().Get("WWW-Authenticate")
	if !strings.Contains(authHeader, `scope="mcp.write"`) {
		t.Fatalf("WWW-Authenticate = %q, want required scope hint on insufficient_scope challenge", authHeader)
	}
	if !strings.Contains(authHeader, `error="insufficient_scope"`) {
		t.Fatalf("WWW-Authenticate = %q, want insufficient_scope error", authHeader)
	}
}

// TestRequireScopeChallengeNamesResourceMetadata covers step-up: a client can
// only ask for more scope if the challenge says where to ask.
func TestRequireScopeChallengeNamesResourceMetadata(t *testing.T) {
	const metadataURL = "https://mcp.example.test/.well-known/oauth-protected-resource"
	bearer := oauth.Bearer(oauth.BearerConfig{
		TokenValidator: &mockPATValidator{result: &oauth.PATAuthResult{
			UserID: "user-1", Scopes: []string{"mcp.read", "mcp.write"}, ScopeType: "project", ScopeTarget: "alpha",
		}},
		ResourceMetadataURL: metadataURL,
	})
	unreachable := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("handler was called") })
	tests := map[string]http.Handler{
		"missing scope": oauth.RequireScope("mcp.admin")(unreachable),
		"wrong target": oauth.RequireScopeForTarget("mcp.write", func(*http.Request) (oauth.Target, error) {
			return oauth.Target{ScopeType: "project", Target: "beta"}, nil
		})(unreachable),
	}
	for name, handler := range tests {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			request.Header.Set("Authorization", "Bearer pat")
			response := httptest.NewRecorder()
			bearer(handler).ServeHTTP(response, request)

			if response.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", response.Code)
			}
			if got := response.Header().Get("WWW-Authenticate"); !strings.Contains(got, `resource_metadata="`+metadataURL+`"`) {
				t.Fatalf("WWW-Authenticate = %q, want resource_metadata", got)
			}
		})
	}
}

func TestRequireScopeForTargetRejectsPATOutsideBoundary(t *testing.T) {
	validator := &mockPATValidator{result: &oauth.PATAuthResult{
		UserID:      "user-456",
		TokenID:     "token-789",
		ScopeType:   "workspace",
		ScopeTarget: "workspace-1",
		Scopes:      []string{"mcp.write"},
	}}
	handler := oauth.Bearer(oauth.BearerConfig{TokenValidator: validator})(
		oauth.RequireScopeForTarget("mcp.write", func(*http.Request) (oauth.Target, error) {
			return oauth.Target{ScopeType: "workspace", Target: "workspace-2"}, nil
		})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Fatal("handler was called outside PAT boundary")
		})),
	)

	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	request.Header.Set("Authorization", "Bearer pat-secret")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.Code)
	}
}

func TestRequireScopeForTargetAllowsPATInsideBoundary(t *testing.T) {
	validator := &mockPATValidator{result: &oauth.PATAuthResult{
		UserID:      "user-456",
		TokenID:     "token-789",
		ScopeType:   "workspace",
		ScopeTarget: "workspace-1",
		Scopes:      []string{"mcp.write"},
	}}
	handler := oauth.Bearer(oauth.BearerConfig{TokenValidator: validator})(
		oauth.RequireScopeForTarget("mcp.write", func(*http.Request) (oauth.Target, error) {
			return oauth.Target{ScopeType: "workspace", Target: "workspace-1"}, nil
		})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})),
	)

	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	request.Header.Set("Authorization", "Bearer pat-secret")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", response.Code)
	}
}

func TestRequireScopeForTargetAllowsOAuthByScope(t *testing.T) {
	session := openid.NewDefaultSession()
	session.Subject = "user-123"
	session.ExpiresAt = map[oauth2.TokenType]time.Time{oauth2.AccessToken: time.Now().Add(time.Hour)}
	request := oauth2.NewAccessRequest(session)
	request.GrantedScope = oauth2.Arguments{"mcp.write"}
	request.GrantedAudience = oauth2.Arguments{"https://mcp.example.test/mcp"}
	handler := oauth.Bearer(oauth.BearerConfig{
		Introspector:     &mockIntrospector{validTokens: map[string]*oauth2.AccessRequest{"valid-token": request}},
		ExpectedAudience: "https://mcp.example.test/mcp",
	})(oauth.RequireScopeForTarget("mcp.write", func(*http.Request) (oauth.Target, error) {
		return oauth.Target{ScopeType: "workspace", Target: "workspace-1"}, nil
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))

	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer valid-token")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)

	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", response.Code)
	}
}

func TestRequireScopeForTargetRejectsResolverError(t *testing.T) {
	validator := &mockPATValidator{result: &oauth.PATAuthResult{
		UserID:      "user-456",
		TokenID:     "token-789",
		ScopeType:   "workspace",
		ScopeTarget: "workspace-1",
		Scopes:      []string{"mcp.write"},
	}}
	handler := oauth.Bearer(oauth.BearerConfig{TokenValidator: validator})(
		oauth.RequireScopeForTarget("mcp.write", func(*http.Request) (oauth.Target, error) {
			return oauth.Target{}, errTestResolver
		})(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			t.Fatal("handler was called after resolver error")
		})),
	)

	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	request.Header.Set("Authorization", "Bearer pat-secret")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.Code)
	}
}

func TestBearerWithoutExpectedAudiencePanics(t *testing.T) {
	defer func() {
		if err, _ := recover().(error); !errors.Is(err, oauth.ErrExpectedAudienceRequired) {
			t.Fatalf("recovered %v, want ErrExpectedAudienceRequired", err)
		}
	}()
	oauth.Bearer(oauth.BearerConfig{Introspector: &mockIntrospector{}})
}

func TestBearerEnforcesRequiredScopes(t *testing.T) {
	const (
		resource    = "https://mcp.example.test/mcp"
		metadataURL = "https://mcp.example.test/.well-known/oauth-protected-resource/mcp"
	)
	for _, source := range []string{oauth.AuthSourceOAuth2, oauth.AuthSourcePAT} {
		for _, tt := range []struct {
			name    string
			granted []string
			want    int
		}{
			{name: "all granted", granted: []string{"mcp.read", "mcp.write"}, want: http.StatusNoContent},
			{name: "one missing", granted: []string{"mcp.read"}, want: http.StatusForbidden},
			{name: "none granted", want: http.StatusForbidden},
		} {
			t.Run(source+"/"+tt.name, func(t *testing.T) {
				cfg := oauth.BearerConfig{
					RequiredScopes:      []string{"mcp.read", "mcp.write"},
					ResourceMetadataURL: metadataURL,
					ExpectedAudience:    resource,
				}
				if source == oauth.AuthSourcePAT {
					cfg.TokenValidator = &mockPATValidator{result: &oauth.PATAuthResult{UserID: "user", Scopes: tt.granted}}
				} else {
					session := openid.NewDefaultSession()
					session.ExpiresAt = map[oauth2.TokenType]time.Time{oauth2.AccessToken: time.Now().Add(time.Hour)}
					request := oauth2.NewAccessRequest(session)
					request.GrantedScope = tt.granted
					request.GrantedAudience = oauth2.Arguments{resource}
					cfg.Introspector = &mockIntrospector{validTokens: map[string]*oauth2.AccessRequest{"token": request}}
				}
				handler := oauth.Bearer(cfg)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusNoContent)
				}))
				request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
				request.Header.Set("Authorization", "Bearer token")
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, request)

				if response.Code != tt.want {
					t.Fatalf("status = %d, want %d", response.Code, tt.want)
				}
				if tt.want != http.StatusForbidden {
					return
				}
				challenge := response.Header().Get("WWW-Authenticate")
				for _, part := range []string{
					`error="insufficient_scope"`, `scope="mcp.read mcp.write"`, `resource_metadata="` + metadataURL + `"`,
				} {
					if !strings.Contains(challenge, part) {
						t.Errorf("WWW-Authenticate = %q, want %s", challenge, part)
					}
				}
			})
		}
	}
}

func TestRequireScopeForTargetAllowsUnscopedPAT(t *testing.T) {
	validator := &mockPATValidator{result: &oauth.PATAuthResult{
		UserID:  "user-456",
		TokenID: "token-789",
		Scopes:  []string{"mcp.write"},
	}}
	handler := oauth.Bearer(oauth.BearerConfig{TokenValidator: validator})(
		oauth.RequireScopeForTarget("mcp.write", func(*http.Request) (oauth.Target, error) {
			return oauth.Target{ScopeType: "workspace", Target: "workspace-2"}, nil
		})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})),
	)

	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	request.Header.Set("Authorization", "Bearer pat-secret")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", response.Code)
	}
}

func TestBearerDeniesMissingAuthConfigByDefault(t *testing.T) {
	handler := oauth.Bearer(oauth.BearerConfig{})(http.HandlerFunc(
		func(http.ResponseWriter, *http.Request) {
			t.Fatal("handler was called with missing auth config")
		},
	))

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/mcp", nil))

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", response.Code)
	}
}

func TestBearerAllowsWhenAuthDisabledExplicitly(t *testing.T) {
	handler := oauth.Bearer(oauth.BearerConfig{AllowUnauthenticated: true})(oauth.RequireScope("mcp.read")(http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		},
	)))

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/mcp", nil))

	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", response.Code)
	}
}

// TestBearerChallengeShapePerRejectionReason pins the RFC 6750 challenge each
// rejection path emits. Clients parse these headers by splitting on commas and
// unescaping quoted strings, so the shape is part of the contract.
func TestBearerChallengeShapePerRejectionReason(t *testing.T) {
	t.Parallel()

	const metadataURL = "https://mcp.example.test/.well-known/oauth-protected-resource/mcp"

	expiredSession := openid.NewDefaultSession()
	expiredSession.Subject = "user-expired"
	expiredSession.ExpiresAt = map[oauth2.TokenType]time.Time{}
	expiredSession.ExpiresAt[oauth2.AccessToken] = time.Now().Add(-time.Hour)
	expiredRequest := oauth2.NewAccessRequest(expiredSession)
	expiredRequest.GrantedAudience = oauth2.Arguments{"https://mcp.example.test/mcp"}

	wrongAudienceSession := openid.NewDefaultSession()
	wrongAudienceSession.Subject = "user-wrong-aud"
	wrongAudienceSession.ExpiresAt = map[oauth2.TokenType]time.Time{}
	wrongAudienceSession.ExpiresAt[oauth2.AccessToken] = time.Now().Add(time.Hour)
	wrongAudienceRequest := oauth2.NewAccessRequest(wrongAudienceSession)
	wrongAudienceRequest.GrantedAudience = oauth2.Arguments{"https://other.example.test/mcp"}

	tests := []struct {
		name          string
		cfg           oauth.BearerConfig
		withScope     string
		token         string
		contextScopes oauth2.Arguments
		wantCode      int
		wantError     string
		wantScopeHint string
	}{
		{
			name: "missing token",
			cfg: oauth.BearerConfig{
				Introspector:        &mockIntrospector{validTokens: map[string]*oauth2.AccessRequest{}},
				ExpectedAudience:    "https://mcp.example.test/mcp",
				ResourceMetadataURL: metadataURL,
			},
			wantCode:  http.StatusUnauthorized,
			wantError: "invalid_token",
		},
		{
			name: "invalid token",
			cfg: oauth.BearerConfig{
				Introspector:        &mockIntrospector{validTokens: map[string]*oauth2.AccessRequest{}},
				ExpectedAudience:    "https://mcp.example.test/mcp",
				ResourceMetadataURL: metadataURL,
			},
			token:     "not-a-token",
			wantCode:  http.StatusUnauthorized,
			wantError: "invalid_token",
		},
		{
			name: "expired token",
			cfg: oauth.BearerConfig{
				Introspector:        &mockIntrospector{validTokens: map[string]*oauth2.AccessRequest{"expired": expiredRequest}},
				ExpectedAudience:    "https://mcp.example.test/mcp",
				ResourceMetadataURL: metadataURL,
				Now:                 time.Now,
			},
			token:     "expired",
			wantCode:  http.StatusUnauthorized,
			wantError: "invalid_token",
		},
		{
			name: "wrong audience",
			cfg: oauth.BearerConfig{
				Introspector:        &mockIntrospector{validTokens: map[string]*oauth2.AccessRequest{"wrong-aud": wrongAudienceRequest}},
				ResourceMetadataURL: metadataURL,
				Now:                 time.Now,
				ExpectedAudience:    "https://mcp.example.test/mcp",
			},
			token:     "wrong-aud",
			wantCode:  http.StatusUnauthorized,
			wantError: "invalid_token",
		},
		{
			name:          "authenticated without any scope",
			cfg:           oauth.BearerConfig{AllowUnauthenticated: true},
			withScope:     "mcp.write",
			wantCode:      http.StatusUnauthorized,
			wantError:     "invalid_token",
			wantScopeHint: "mcp.write",
		},
		{
			name:          "insufficient scope",
			cfg:           oauth.BearerConfig{AllowUnauthenticated: true},
			withScope:     "mcp.write",
			contextScopes: oauth2.Arguments{"mcp.read"},
			wantCode:      http.StatusForbidden,
			wantError:     "insufficient_scope",
			wantScopeHint: "mcp.write",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := oauth.Bearer(tt.cfg)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("handler was called for a rejected request")
			}))
			if tt.withScope != "" {
				handler = oauth.RequireScope(tt.withScope)(handler)
			}

			request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			if tt.token != "" {
				request.Header.Set("Authorization", "Bearer "+tt.token)
			}
			if len(tt.contextScopes) > 0 {
				request = request.WithContext(oauth.WithScopes(request.Context(), tt.contextScopes))
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)

			if response.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d; challenge=%q", response.Code, tt.wantCode, response.Header().Get("WWW-Authenticate"))
			}
			challenge := response.Header().Get("WWW-Authenticate")
			if !strings.HasPrefix(challenge, `Bearer realm="OAuth"`) {
				t.Fatalf("WWW-Authenticate = %q, want a Bearer realm=OAuth challenge", challenge)
			}
			if !strings.Contains(challenge, `error="`+tt.wantError+`"`) {
				t.Fatalf("WWW-Authenticate = %q, want error=%s", challenge, tt.wantError)
			}
			if tt.cfg.ResourceMetadataURL != "" && !strings.Contains(challenge, "resource_metadata=") {
				t.Fatalf("WWW-Authenticate = %q, want resource_metadata so clients can recover", challenge)
			}
			hasScopeHint := strings.Contains(challenge, `scope="`)
			if tt.wantScopeHint == "" && hasScopeHint {
				t.Fatalf("WWW-Authenticate = %q, want no scope hint without required scopes", challenge)
			}
			if tt.wantScopeHint != "" && !strings.Contains(challenge, `scope="`+tt.wantScopeHint+`"`) {
				t.Fatalf("WWW-Authenticate = %q, want scope=%q", challenge, tt.wantScopeHint)
			}
		})
	}
}

func TestBearerChallengeEscapesQuotedAuthParams(t *testing.T) {
	t.Parallel()

	// A quote, comma, and backslash in the metadata URL must not be able to
	// terminate the quoted string or start a new auth-param.
	const hostileURL = `https://mcp.example.test/a,b"c\d`

	middleware := oauth.Bearer(oauth.BearerConfig{
		Introspector:        &mockIntrospector{validTokens: map[string]*oauth2.AccessRequest{}},
		ExpectedAudience:    "https://mcp.example.test/mcp",
		ResourceMetadataURL: hostileURL,
	})
	handler := middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("handler was called without a token")
	}))

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/mcp", nil))

	challenge := response.Header().Get("WWW-Authenticate")
	if !strings.Contains(challenge, `resource_metadata="`+`https://mcp.example.test/a,b\"c\\d`+`"`) {
		t.Fatalf("WWW-Authenticate = %q, want the metadata URL quoted with quotes and backslashes escaped", challenge)
	}
}
