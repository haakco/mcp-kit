package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/http"
	"sync"
	"time"

	"authelia.com/provider/jose"
	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/token/jwt"
	"github.com/haakco/mcp-kit/audit"
	"github.com/haakco/mcp-kit/oauth/keys"
	"golang.org/x/sync/singleflight"

	"github.com/haakco/mcp-kit/oauth/storage"
)

// Provider owns OAuth provider state and HTTP handlers.
type Provider struct {
	oauth        oauth2.Provider
	issuer       string
	audience     string
	auditEmitter audit.Emitter
	replayWindow time.Duration
	now          func() time.Time
	replayCache  *refreshReplayCache
	documents    storage.ClientMetadataResolver
	// refreshTokenUsable asks shared storage whether a refresh token may still be
	// presented.
	refreshTokenUsable func(ctx context.Context, token string) bool
}

// New constructs an OAuth provider backed by authelia.com/provider/oauth2.
func New(cfg Config) (*Provider, error) {
	if err := cfg.applyDefaults(); err != nil {
		return nil, err
	}

	oauthConfig := &oauth2.Config{
		GlobalSecret:          cfg.Secret,
		AccessTokenLifespan:   cfg.AccessTokenLifespan,
		RefreshTokenLifespan:  cfg.RefreshTokenLifespan,
		AuthorizeCodeLifespan: cfg.AuthorizeCodeLifespan,
		IDTokenLifespan:       cfg.IDTokenLifespan,
		Issuer:                cfg.Issuer,
		MinParameterEntropy:   oauth2.MinParameterEntropy,
		RefreshTokenScopes:    []string{},
		EnforcePKCE:           true,
	}
	jwtStrategy := &jwt.DefaultStrategy{
		Config: oauthConfig,
		Issuer: &keyManagerIssuer{manager: cfg.KeyManager},
	}
	strategy := &compose.CommonStrategy{
		CoreStrategy:               hoauth2.NewHMACCoreStrategy(oauthConfig, "ory_%s_"),
		OpenIDConnectTokenStrategy: compose.NewOpenIDConnectStrategy(nil, jwtStrategy, oauthConfig),
		Strategy:                   jwtStrategy,
	}
	documents := newClientMetadataResolver(cfg)
	oauthStorage := storage.New(cfg.Store).WithClock(cfg.Now).WithClientMetadataResolver(documents)
	factories := []compose.Factory{
		compose.OAuth2AuthorizeExplicitFactory,
		compose.OAuth2RefreshTokenGrantFactory,
		compose.OpenIDConnectExplicitFactory,
		compose.OpenIDConnectRefreshFactory,
		compose.OAuth2TokenIntrospectionFactory,
		compose.OAuth2TokenRevocationFactory,
		compose.OAuth2PKCEFactory,
	}
	if cfg.ClientCredentials != nil {
		factories = append(factories, clientCredentialsFactory(cfg.ClientCredentials, cfg.Audience))
	}
	oauthProvider := compose.Compose(oauthConfig, oauthStorage, strategy, factories...)

	return &Provider{
		oauth:        oauthProvider,
		issuer:       cfg.Issuer,
		audience:     cfg.Audience,
		auditEmitter: cfg.AuditEmitter,
		replayWindow: cfg.RefreshReplayWindow,
		now:          cfg.Now,
		replayCache:  newRefreshReplayCache(),
		documents:    documents,
		refreshTokenUsable: func(ctx context.Context, token string) bool {
			_, err := oauthStorage.GetRefreshTokenSession(ctx, strategy.RefreshTokenSignature(ctx, token), nil)
			return err == nil
		},
	}, nil
}

// OAuth2Provider exposes the underlying OAuth2 provider for advanced consumers.
func (p *Provider) OAuth2Provider() oauth2.Provider {
	return p.oauth
}

type keyManagerIssuer struct {
	manager *keys.Manager
}

func (i *keyManagerIssuer) GetIssuerJWK(ctx context.Context, kid, alg, use string) (*jose.JSONWebKey, error) {
	if use != "" && use != keys.KeyUseSignature {
		return nil, &jwt.JWKLookupError{Description: "unsupported key use"}
	}
	if alg != "" && alg != keys.SigningAlgorithm {
		return nil, &jwt.JWKLookupError{Description: "unsupported signing algorithm"}
	}
	privateKey, activeKID, err := i.manager.GetActivePrivateKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("get active signing key: %w", err)
	}
	if kid != "" && kid != activeKID {
		return nil, &jwt.JWKLookupError{Description: "signing key not found"}
	}
	return &jose.JSONWebKey{
		Key:       privateKey,
		KeyID:     activeKID,
		Algorithm: keys.SigningAlgorithm,
		Use:       keys.KeyUseSignature,
	}, nil
}

func (i *keyManagerIssuer) GetIssuerStrictJWK(ctx context.Context, kid, alg, use string) (*jose.JSONWebKey, error) {
	return i.GetIssuerJWK(ctx, kid, alg, use)
}

func (*keyManagerIssuer) GetIssuerSigningAlgValues(context.Context) []string {
	return []string{keys.SigningAlgorithm}
}

func (*keyManagerIssuer) GetIssuerDecryptionAlgValues(context.Context) []string {
	return nil
}

// ClientMetadataResolver returns the resolver the provider uses for Client ID
// Metadata Documents, or nil when they are disabled. Use it for your own lookups,
// such as recording consent, so that they share its cache during an outage.
func (p *Provider) ClientMetadataResolver() storage.ClientMetadataResolver {
	return p.documents
}

func newClientMetadataResolver(cfg Config) storage.ClientMetadataResolver {
	if cfg.ClientIDMetadata.Disabled {
		return nil
	}
	return NewClientIDMetadataFetcher(
		cfg.ClientIDMetadata,
		ClientMetadataPolicy{
			Audience:      cfg.Audience,
			AllowedScopes: cfg.AllowedScopes,
		},
		cfg.Now,
	)
}

type replayedTokenResponse struct {
	body          []byte
	header        http.Header
	status        int
	rotatedAt     time.Time
	firstReplayAt time.Time
	replayCount   int64
	expiresAt     time.Time
}

type refreshReplayOutcome struct {
	response replayedTokenResponse
	owner    *int
	isReplay bool
}

type refreshReplayCache struct {
	mu      sync.Mutex
	entries map[string]replayedTokenResponse
	group   singleflight.Group
}

func newRefreshReplayCache() *refreshReplayCache {
	return &refreshReplayCache{entries: map[string]replayedTokenResponse{}}
}

// refreshReplayKey identifies a refresh request. It starts with a digest of the
// client and token, which audit events use to correlate a token's requests. The
// client's credentials follow, because a cached answer skips client
// authentication: only a request with the same credentials may get it.
func refreshReplayKey(r *http.Request, clientID string, refreshToken string) string {
	token := sha256.Sum256([]byte(clientID + "\x00" + refreshToken))
	credentials := sha256.Sum256([]byte(r.Header.Get("Authorization") + "\x00" + r.PostForm.Get("client_secret")))
	return hex.EncodeToString(token[:]) + hex.EncodeToString(credentials[:])
}

func (c *refreshReplayCache) replay(key string, now time.Time) (replayedTokenResponse, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	entry, ok := c.entries[key]
	if !ok {
		return replayedTokenResponse{}, false
	}
	if !entry.expiresAt.After(now) {
		delete(c.entries, key)
		return replayedTokenResponse{}, false
	}
	if entry.firstReplayAt.IsZero() {
		entry.firstReplayAt = now
	}
	entry.replayCount++
	c.entries[key] = entry
	return cloneReplayedResponse(entry), true
}

// set stores a response and drops the expired ones, which nobody asks for again.
func (c *refreshReplayCache) set(key string, entry replayedTokenResponse, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()

	maps.DeleteFunc(c.entries, func(_ string, stored replayedTokenResponse) bool {
		return !stored.expiresAt.After(now)
	})
	c.entries[key] = cloneReplayedResponse(entry)
}

func cloneReplayedResponse(entry replayedTokenResponse) replayedTokenResponse {
	entry.body = append([]byte{}, entry.body...)
	entry.header = entry.header.Clone()
	return entry
}
