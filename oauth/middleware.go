package oauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
)

type contextKey string

const (
	contextKeyUserID      contextKey = "oauth.user_id"
	contextKeyScopes      contextKey = "oauth.scopes"
	contextKeyScopeType   contextKey = "oauth.scope_type"
	contextKeyScopeTarget contextKey = "oauth.scope_target"
	contextKeyAuthSource  contextKey = "oauth.source"
	contextKeyMetadataURL contextKey = "oauth.resource_metadata_url"

	// AuthSourceOAuth2 indicates a Fosite-issued bearer token authenticated the request.
	AuthSourceOAuth2 = "oauth2"
	// AuthSourcePAT indicates a personal access token authenticated the request.
	AuthSourcePAT = "pat"
)

type authDisabledKey struct{}

// Target identifies a consumer resource protected by a target-scoped PAT.
type Target struct {
	ScopeType string
	Target    string
}

// TargetResolver resolves the target resource for the current request.
type TargetResolver func(r *http.Request) (Target, error)

// BearerConfig configures Bearer middleware.
type BearerConfig struct {
	Introspector        TokenIntrospector
	SessionFactory      func() oauth2.Session
	ResourceMetadataURL string
	// RequiredScopes must all be granted to the OAuth token or PAT. A request
	// without them gets 403 insufficient_scope, so the client can ask for more.
	// A 401 names them too, so the client knows what to request at sign-in.
	// List only what every request needs, not every scope the server supports.
	RequiredScopes       []string
	TokenValidator       TokenValidator
	Now                  func() time.Time
	RecordUsageTimeout   time.Duration
	MaxUsageRecorders    int
	AllowUnauthenticated bool

	// ExpectedAudience is the resource URL of this server. OAuth tokens issued for
	// another resource are refused. It is required with an Introspector.
	ExpectedAudience string
}

// ErrExpectedAudienceRequired reports a BearerConfig that would accept OAuth
// tokens issued for any resource.
var ErrExpectedAudienceRequired = errors.New(
	"oauth: BearerConfig.ExpectedAudience is required with an Introspector: set it to this server's resource URL")

// Validate reports whether the configuration can protect a server.
func (c BearerConfig) Validate() error {
	if c.Introspector != nil && c.ExpectedAudience == "" {
		return ErrExpectedAudienceRequired
	}
	return nil
}

// Bearer validates OAuth bearer tokens and optional PATs. It panics when
// cfg.Validate fails; mcpkit.New returns that error instead.
func Bearer(cfg BearerConfig) func(http.Handler) http.Handler {
	if err := cfg.Validate(); err != nil {
		panic(err)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.SessionFactory == nil {
		cfg.SessionFactory = func() oauth2.Session { return NewEmptySession() }
	}
	if cfg.RecordUsageTimeout == 0 {
		cfg.RecordUsageTimeout = 2 * time.Second
	}
	if cfg.MaxUsageRecorders == 0 {
		cfg.MaxUsageRecorders = 32
	}
	usageLimiter := make(chan struct{}, cfg.MaxUsageRecorders)
	scopeHint := challengeScopeHint(cfg.RequiredScopes)

	return func(next http.Handler) http.Handler {
		serve := func(w http.ResponseWriter, r *http.Request, ctx context.Context) {
			if !hasScopes(GetScopes(ctx), cfg.RequiredScopes) {
				writeBearerChallenge(w, cfg.ResourceMetadataURL, scopeHint, http.StatusForbidden)
				return
			}
			// RequireScope names the metadata URL in its own challenges.
			next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, contextKeyMetadataURL, cfg.ResourceMetadataURL)))
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if cfg.Introspector == nil && cfg.TokenValidator == nil && cfg.AllowUnauthenticated {
				next.ServeHTTP(w, r.WithContext(WithAuthDisabled(r.Context())))
				return
			}

			token := extractBearerToken(r)
			if token == "" {
				writeBearerChallenge(w, cfg.ResourceMetadataURL, scopeHint, http.StatusUnauthorized)
				return
			}

			if cfg.TokenValidator != nil {
				if result, ok := validatePAT(r.Context(), cfg.TokenValidator, token); ok {
					recordPATUsage(cfg.TokenValidator, result.TokenID, cfg.RecordUsageTimeout, usageLimiter)
					serve(w, r, contextWithPAT(r.Context(), result))
					return
				}
			}

			if cfg.Introspector == nil {
				writeBearerChallenge(w, cfg.ResourceMetadataURL, scopeHint, http.StatusUnauthorized)
				return
			}
			request, ok := validateAccessToken(r.Context(), cfg, token)
			if !ok {
				writeBearerChallenge(w, cfg.ResourceMetadataURL, scopeHint, http.StatusUnauthorized)
				return
			}
			serve(w, r, contextWithOAuth(r.Context(), request))
		})
	}
}

func resourceMetadataURL(ctx context.Context) string {
	value, _ := ctx.Value(contextKeyMetadataURL).(string)
	return value
}

func hasScopes(granted oauth2.Arguments, required []string) bool {
	for _, scope := range required {
		if trimmed := strings.TrimSpace(scope); trimmed != "" && !granted.Has(trimmed) {
			return false
		}
	}
	return true
}

// RequireScope denies requests that lack scope. Use it inside Bearer, which
// supplies the metadata URL for its challenges.
func RequireScope(scope string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if IsAuthDisabled(r.Context()) {
				next.ServeHTTP(w, r)
				return
			}
			if !GetScopes(r.Context()).Has(scope) {
				status := http.StatusForbidden
				if len(GetScopes(r.Context())) == 0 {
					status = http.StatusUnauthorized
				}
				writeBearerChallenge(w, resourceMetadataURL(r.Context()), scope, status)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireScopeForTarget denies requests that lack scope or whose PAT boundary
// does not cover the resolved target. OAuth bearer tokens are checked by scope
// only; PATs with an empty boundary are treated as full access.
func RequireScopeForTarget(scope string, resolve TargetResolver) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return RequireScope(scope)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if GetAuthSource(r.Context()) != AuthSourcePAT {
				next.ServeHTTP(w, r)
				return
			}
			target, err := resolve(r)
			if err != nil || !patCoversTarget(r.Context(), target) {
				writeBearerChallenge(w, resourceMetadataURL(r.Context()), scope, http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		}))
	}
}

// WithAuthDisabled marks a request as intentionally unauthenticated because auth is disabled.
func WithAuthDisabled(ctx context.Context) context.Context {
	return context.WithValue(ctx, authDisabledKey{}, true)
}

// IsAuthDisabled reports whether auth is disabled for this request.
func IsAuthDisabled(ctx context.Context) bool {
	value, _ := ctx.Value(authDisabledKey{}).(bool)
	return value
}

// WithScopes stores granted scopes in context.
func WithScopes(ctx context.Context, scopes oauth2.Arguments) context.Context {
	return context.WithValue(ctx, contextKeyScopes, append(oauth2.Arguments{}, scopes...))
}

// GetUserID returns the authenticated subject.
func GetUserID(ctx context.Context) string {
	value, _ := ctx.Value(contextKeyUserID).(string)
	return value
}

// GetScopes returns granted scopes.
func GetScopes(ctx context.Context) oauth2.Arguments {
	value, _ := ctx.Value(contextKeyScopes).(oauth2.Arguments)
	return value
}

// GetScopeType returns the PAT scope type, when present.
func GetScopeType(ctx context.Context) string {
	value, _ := ctx.Value(contextKeyScopeType).(string)
	return value
}

// GetScopeTarget returns the PAT scope target, when present.
func GetScopeTarget(ctx context.Context) string {
	value, _ := ctx.Value(contextKeyScopeTarget).(string)
	return value
}

// GetAuthSource returns the auth mechanism that authenticated the request.
func GetAuthSource(ctx context.Context) string {
	value, _ := ctx.Value(contextKeyAuthSource).(string)
	return value
}

// validateAccessToken returns the request a live access token for this server was
// issued for.
func validateAccessToken(ctx context.Context, cfg BearerConfig, token string) (oauth2.AccessRequester, bool) {
	use, request, err := cfg.Introspector.IntrospectToken(ctx, token, oauth2.AccessToken, cfg.SessionFactory())
	// The introspector also recognises refresh tokens, whatever it is asked for.
	if err != nil || use == oauth2.RefreshToken {
		return nil, false
	}
	if !request.GetGrantedAudience().Has(cfg.ExpectedAudience) {
		return nil, false
	}
	expiresAt := request.GetSession().GetExpiresAt(oauth2.AccessToken)
	return request, expiresAt.IsZero() || !expiresAt.Before(cfg.Now())
}

func validatePAT(ctx context.Context, validator TokenValidator, token string) (*PATAuthResult, bool) {
	result, err := validator.ValidateAndResolve(ctx, token)
	return result, err == nil && result != nil
}

func recordPATUsage(validator TokenValidator, tokenID string, timeout time.Duration, limiter chan struct{}) {
	select {
	case limiter <- struct{}{}:
	default:
		return
	}

	go func() {
		defer func() { <-limiter }()
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		validator.RecordUsage(ctx, tokenID)
	}()
}

func contextWithPAT(ctx context.Context, result *PATAuthResult) context.Context {
	ctx = context.WithValue(ctx, contextKeyUserID, result.UserID)
	ctx = context.WithValue(ctx, contextKeyScopeType, result.ScopeType)
	ctx = context.WithValue(ctx, contextKeyScopeTarget, result.ScopeTarget)
	ctx = context.WithValue(ctx, contextKeyAuthSource, AuthSourcePAT)
	return WithScopes(ctx, oauth2.Arguments(result.Scopes))
}

func contextWithOAuth(ctx context.Context, request oauth2.AccessRequester) context.Context {
	ctx = context.WithValue(ctx, contextKeyUserID, request.GetSession().GetSubject())
	ctx = context.WithValue(ctx, contextKeyAuthSource, AuthSourceOAuth2)
	return WithScopes(ctx, request.GetGrantedScopes())
}

func patCoversTarget(ctx context.Context, target Target) bool {
	scopeType := GetScopeType(ctx)
	scopeTarget := GetScopeTarget(ctx)
	if scopeType == "" && scopeTarget == "" {
		return true
	}
	return scopeType == target.ScopeType && scopeTarget == target.Target
}

func extractBearerToken(r *http.Request) string {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

func writeBearerChallenge(w http.ResponseWriter, resourceMetadataURL string, requiredScope string, status int) {
	challenge := `Bearer realm="OAuth"`
	if resourceMetadataURL != "" {
		challenge += `, resource_metadata="` + quoteAuthParam(resourceMetadataURL) + `"`
	}

	w.Header().Set("WWW-Authenticate", challenge)
	w.Header().Set("Content-Type", "application/json")

	if status == http.StatusForbidden {
		if requiredScope != "" {
			challenge += `, error="insufficient_scope", error_description="Requires scope: ` + quoteAuthParam(requiredScope) +
				`", scope="` + quoteAuthParam(requiredScope) + `"`
			w.Header().Set("WWW-Authenticate", challenge)
		}
		w.WriteHeader(status)
		writeOAuthErrorBody(w, "insufficient_scope", fmt.Sprintf("requires scope: %s", requiredScope))
		return
	}
	challenge += `, error="invalid_token", error_description="Missing or invalid access token"`
	if requiredScope != "" {
		challenge += `, scope="` + quoteAuthParam(requiredScope) + `"`
	}
	w.Header().Set("WWW-Authenticate", challenge)
	w.WriteHeader(status)
	writeOAuthErrorBody(w, "invalid_token", "Missing or invalid access token")
}

func challengeScopeHint(scopes []string) string {
	clean := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		if trimmed := strings.TrimSpace(scope); trimmed != "" {
			clean = append(clean, trimmed)
		}
	}
	return strings.Join(clean, " ")
}

func quoteAuthParam(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return replacer.Replace(value)
}
