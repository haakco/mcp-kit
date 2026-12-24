package oauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/haakco/mcp-kit/audit"
)

const maxTokenFormBytes = 1 << 20

// AddIssuerParameter records the RFC 9207 `iss` parameter on a successful
// authorization response.
//
// Fosite does not emit `iss` itself. Without it a client cannot tell that the
// authorization response came from the issuer it started the flow with, so a
// malicious or misconfigured authorization server could hand a code to a
// client expecting a different one. Both of the kit's authorize handlers call
// this before writing the response.
func (p *Provider) AddIssuerParameter(response oauth2.AuthorizeResponder) {
	if p.issuer == "" {
		return
	}
	if response.GetParameters().Get("iss") != "" {
		return
	}
	response.AddParameter("iss", p.issuer)
}

// SubjectResolver returns the authenticated subject for an authorize request.
type SubjectResolver func(r *http.Request) (Subject, error)

// AuthorizeHandler returns an OAuth authorization endpoint that grants
// requested scopes immediately to whatever SubjectResolver returns.
//
// This is a demo handler. It does not authenticate the browser session, does
// not collect explicit user consent, and does not bind the canonical resource
// audience server-side per RFC 8707. Production servers should replace it with
// oauth/consent.NewHandler.
func (p *Provider) AuthorizeHandler(resolve SubjectResolver) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if state := r.URL.Query().Get("state"); len(state) < 8 {
			http.Error(w, "invalid_state", http.StatusBadRequest)
			return
		}
		if !validCodeChallenge(r.URL.Query().Get("code_challenge"), r.URL.Query().Get("code_challenge_method")) {
			http.Error(w, "invalid_code_challenge", http.StatusBadRequest)
			return
		}

		requester, err := p.oauth.NewAuthorizeRequest(ctx, r)
		if err != nil {
			p.oauth.WriteAuthorizeError(ctx, w, requester, err)
			return
		}

		subject, err := resolve(r)
		if err != nil {
			p.oauth.WriteAuthorizeError(ctx, w, requester, err)
			return
		}
		grantSubjectScopes(requester, subject.GrantedScopes)
		p.grantTargets(requester)

		response, err := p.oauth.NewAuthorizeResponse(ctx, requester, NewSession(subject))
		if err != nil {
			p.oauth.WriteAuthorizeError(ctx, w, requester, err)
			return
		}
		p.AddIssuerParameter(response)
		p.oauth.WriteAuthorizeResponse(ctx, w, requester, response)
	})
}

func validCodeChallenge(challenge string, method string) bool {
	if method != "S256" {
		return false
	}
	if len(challenge) != 43 {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(challenge)
	return err == nil
}

// TokenHandler returns the OAuth token endpoint.
func (p *Provider) TokenHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxTokenFormBytes)
		if err := r.ParseForm(); err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "invalid form", http.StatusBadRequest)
			return
		}

		grantType := r.PostForm.Get("grant_type")
		clientID := requestClientID(r)
		if grantType == "refresh_token" && p.replayWindow > 0 {
			p.handleReplayableRefresh(w, r, clientID)
			return
		}

		recorder := p.executeTokenRequest(ctx, r, grantType, clientID, false, nil)
		writeReplay(w, recorder.replay())
	})
}

// requestClientID returns the client ID that a token request claims, in the form
// or with client_secret_basic. It is not authenticated.
func requestClientID(r *http.Request) string {
	if clientID := r.PostForm.Get("client_id"); clientID != "" {
		return clientID
	}
	username, _, _ := r.BasicAuth()
	clientID, err := url.QueryUnescape(username)
	if err != nil {
		return ""
	}
	return clientID
}

func (p *Provider) handleReplayableRefresh(w http.ResponseWriter, r *http.Request, clientID string) {
	refreshToken := r.PostForm.Get("refresh_token")
	if refreshToken == "" {
		recorder := p.executeTokenRequest(r.Context(), r, "refresh_token", clientID, false, nil)
		writeReplay(w, recorder.replay())
		return
	}
	key := refreshReplayKey(r, clientID, refreshToken)
	now := p.now().UTC()
	if replay, ok := p.replayRefresh(r.Context(), key, refreshToken, now); ok {
		writeReplay(w, replay)
		p.emitRefreshReplayAudit(r.Context(), clientID, key, replay, now)
		return
	}

	owner := new(int)
	value, _, _ := p.replayCache.group.Do(key, func() (any, error) {
		if replay, ok := p.replayRefresh(r.Context(), key, refreshToken, p.now().UTC()); ok {
			return refreshReplayOutcome{response: replay, owner: owner, isReplay: true}, nil
		}
		rotationAt := p.now().UTC()
		metadata := p.refreshAuditMetadata(key)
		metadata["rotation_at"] = rotationAt.Format(time.RFC3339Nano)
		recorder := p.executeTokenRequest(r.Context(), r, "refresh_token", clientID, false, metadata)
		replay := recorder.replay()
		p.storeRefreshReplay(key, replay, rotationAt)
		return refreshReplayOutcome{response: replay, owner: owner}, nil
	})
	outcome, ok := value.(refreshReplayOutcome)
	if !ok || outcome.response.status == 0 {
		http.Error(w, "token exchange failed", http.StatusInternalServerError)
		return
	}
	if outcome.owner == owner && outcome.isReplay {
		p.emitRefreshReplayAudit(r.Context(), clientID, key, outcome.response, now)
	} else if outcome.owner != owner {
		replay, found := p.replayCache.replay(key, now)
		if found {
			outcome.response = replay
			p.emitRefreshReplayAudit(r.Context(), clientID, key, replay, now)
		}
	}
	writeReplay(w, outcome.response)
}

// replayRefresh returns the cached response for a repeated refresh token. Shared
// storage decides whether the token may be repeated; the cache belongs to one
// process and only keeps the answer identical.
func (p *Provider) replayRefresh(ctx context.Context, key, refreshToken string, now time.Time) (replayedTokenResponse, bool) {
	if !p.refreshTokenUsable(ctx, refreshToken) {
		return replayedTokenResponse{}, false
	}
	return p.replayCache.replay(key, now)
}

func (p *Provider) executeTokenRequest(
	ctx context.Context,
	r *http.Request,
	grantType string,
	clientID string,
	replayed bool,
	metadata map[string]any,
) *tokenResponseRecorder {
	recorder := newTokenResponseRecorder()
	requester, err := p.oauth.NewAccessRequest(ctx, r, NewEmptySession())
	if err != nil {
		p.emitTokenAudit(ctx, "oauth_token_exchange", "failed", requester, grantType, clientID, err, replayed, metadata)
		p.oauth.WriteAccessError(ctx, recorder, requester, err)
		return recorder
	}
	clientID = requester.GetClient().GetID()
	p.grantTargets(requester)

	response, err := p.oauth.NewAccessResponse(ctx, requester)
	if err != nil {
		p.emitTokenAudit(ctx, "oauth_token_exchange", "failed", requester, grantType, clientID, err, replayed, metadata)
		p.oauth.WriteAccessError(ctx, recorder, requester, err)
		return recorder
	}
	p.oauth.WriteAccessResponse(ctx, recorder, requester, response)
	if grantType == "refresh_token" {
		p.emitTokenAudit(ctx, "oauth_refresh", "rotated", requester, grantType, clientID, nil, replayed, metadata)
	} else {
		p.emitTokenAudit(ctx, "oauth_token", "issued", requester, grantType, clientID, nil, replayed, metadata)
	}
	return recorder
}

func (p *Provider) storeRefreshReplay(key string, replay replayedTokenResponse, rotationAt time.Time) {
	if replay.status < http.StatusOK || replay.status >= http.StatusMultipleChoices {
		return
	}
	p.replayCache.set(key, replayedTokenResponse{
		body:      replay.body,
		header:    replay.header,
		status:    replay.status,
		rotatedAt: rotationAt,
		expiresAt: rotationAt.Add(p.replayWindow),
	}, p.now().UTC())
}

func (p *Provider) emitRefreshReplayAudit(
	ctx context.Context,
	clientID string,
	key string,
	replay replayedTokenResponse,
	now time.Time,
) {
	metadata := p.refreshAuditMetadata(key)
	metadata["rotation_at"] = replay.rotatedAt.Format(time.RFC3339Nano)
	metadata["first_replay_at"] = replay.firstReplayAt.Format(time.RFC3339Nano)
	metadata["replay_age_seconds"] = int64(now.Sub(replay.rotatedAt) / time.Second)
	metadata["replay_count"] = replay.replayCount
	metadata["cache_response_returned"] = true
	p.emitTokenAudit(ctx, "oauth_refresh", "replayed", nil, "refresh_token", clientID, nil, true, metadata)
}

func (p *Provider) refreshAuditMetadata(key string) map[string]any {
	return map[string]any{
		"refresh_token_fingerprint": key[:32],
		"replay_window_seconds":     int64(p.replayWindow / time.Second),
		"cache_response_returned":   false,
	}
}

func writeReplay(w http.ResponseWriter, replay replayedTokenResponse) {
	for key, values := range replay.header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(replay.status)
	_, _ = w.Write(replay.body) //nolint:errcheck // replay response already committed; caller cannot recover from write errors
}

func (p *Provider) emitTokenAudit(
	ctx context.Context,
	entityType string,
	action string,
	requester oauth2.AccessRequester,
	grantType string,
	clientID string,
	err error,
	replayed bool,
	extraMetadata map[string]any,
) {
	if p.auditEmitter == nil {
		return
	}
	scope := ""
	if requester != nil {
		scope = strings.Join(requester.GetGrantedScopes(), " ")
		if clientID == "" && requester.GetClient() != nil {
			clientID = requester.GetClient().GetID()
		}
	}
	event := audit.Event{
		EntityType: entityType,
		Action:     action,
		ClientID:   clientID,
		Scope:      scope,
		Metadata: map[string]any{
			"grant_type": grantType,
			"replayed":   replayed,
		},
		Timestamp: p.now().UTC(),
	}
	if err != nil {
		event.Metadata["error_code"] = oauthErrorCode(err)
	}
	for key, value := range extraMetadata {
		event.Metadata[key] = value
	}
	_ = p.auditEmitter.Emit(ctx, event) //nolint:errcheck // audit is non-blocking for token endpoint availability
}

func oauthErrorCode(err error) string {
	var oauthErr *oauth2.RFC6749Error
	if errors.As(err, &oauthErr) && oauthErr.ErrorField != "" {
		return oauthErr.ErrorField
	}
	return "unknown"
}

type tokenResponseRecorder struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func newTokenResponseRecorder() *tokenResponseRecorder {
	return &tokenResponseRecorder{header: http.Header{}}
}

func (r *tokenResponseRecorder) Header() http.Header {
	return r.header
}

func (r *tokenResponseRecorder) WriteHeader(status int) {
	r.status = status
}

func (r *tokenResponseRecorder) Write(data []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.body.Write(data)
}

func (r *tokenResponseRecorder) replay() replayedTokenResponse {
	status := r.status
	if status == 0 {
		status = http.StatusOK
	}
	return replayedTokenResponse{
		body:   r.body.Bytes(),
		header: r.header,
		status: status,
	}
}

// RevokeHandler returns the OAuth token revocation endpoint.
func (p *Provider) RevokeHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if err := p.oauth.NewRevocationRequest(ctx, r); err != nil {
			p.oauth.WriteRevocationResponse(ctx, w, err)
			return
		}
		p.oauth.WriteRevocationResponse(ctx, w, nil)
	})
}

// RegisterRoutes mounts OAuth handlers on mux with prefix, for example
// prefix "/oauth" mounts "/oauth/authorize", "/oauth/token" and "/oauth/revoke".
func (p *Provider) RegisterRoutes(mux *http.ServeMux, prefix string, resolve SubjectResolver) {
	if prefix == "" {
		prefix = "/oauth"
	}
	mux.Handle(prefix+"/authorize", p.AuthorizeHandler(resolve))
	mux.Handle(prefix+"/token", p.TokenHandler())
	mux.Handle(prefix+"/revoke", p.RevokeHandler())
}

// grantTargets grants every requested target, or the provider's audience when
// the request names none. An MCP token's audience is its resource, so each target
// is granted as both: clients may name it as `resource` on a later request, and
// Bearer finds it in the granted audience.
//
// On a token request, the provider has already refused targets that the original
// authorization did not grant.
func (p *Provider) grantTargets(requester targetRequester) {
	targets := slices.Concat(requester.GetRequestedAudience(), requester.GetRequestedResource())
	if len(targets) == 0 && p.audience != "" {
		targets = oauth2.Arguments{p.audience}
		requester.SetRequestedAudience(targets)
	}
	for _, target := range targets {
		requester.GrantAudience(target)
		requester.GrantResource(target)
	}
}

type targetRequester interface {
	GetRequestedAudience() oauth2.Arguments
	SetRequestedAudience(oauth2.Arguments)
	GetRequestedResource() oauth2.Arguments
	GrantAudience(string)
	GrantResource(string)
}

func grantSubjectScopes(requester interface {
	GetRequestedScopes() oauth2.Arguments
	GrantScope(string)
}, granted []string) {
	allowed := map[string]struct{}{}
	for _, scope := range granted {
		allowed[scope] = struct{}{}
	}
	for _, scope := range requester.GetRequestedScopes() {
		if _, ok := allowed[scope]; ok {
			requester.GrantScope(scope)
		}
	}
}
