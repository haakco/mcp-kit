package oauth

import (
	"crypto/rand"
	"fmt"
	"strings"
	"time"

	"github.com/haakco/mcp-kit/audit"
	"github.com/haakco/mcp-kit/oauth/keys"
	"github.com/haakco/mcp-kit/oauth/storage"
)

const (
	// DefaultAccessTokenLifespan keeps stale access tokens short-lived while
	// relying on refresh-token rotation for longer sessions.
	DefaultAccessTokenLifespan = time.Hour
	// DefaultRefreshTokenLifespan gives MCP clients enough time to recover from
	// missed daily use while still forcing periodic reauthorization.
	DefaultRefreshTokenLifespan = 30 * 24 * time.Hour
)

// Config holds settings for the OAuth/OIDC provider.
type Config struct {
	Secret   []byte //nolint:gosec // OAuth HMAC secret supplied by the consumer.
	Issuer   string
	Audience string
	Store    storage.Store

	KeyManager *keys.Manager

	AllowedScopes []string

	AccessTokenLifespan   time.Duration
	RefreshTokenLifespan  time.Duration
	AuthorizeCodeLifespan time.Duration
	IDTokenLifespan       time.Duration

	AuditEmitter audit.Emitter

	// RefreshReplayWindow lets this process answer a repeated refresh token with
	// the same response instead of new tokens. It cannot outlast
	// storage.RefreshTokenGracePeriod, which decides whether a repeat is allowed.
	RefreshReplayWindow time.Duration
	Now                 func() time.Time

	// ClientIDMetadata configures server-side resolution of Client ID Metadata
	// Documents. The zero value enables it with bounded defaults. When it is
	// disabled, only clients in Store can sign in.
	ClientIDMetadata ClientIDMetadataConfig

	// ClientCredentials turns on the client credentials grant, which signs in a
	// confidential client from Store without a person. Nil leaves it off. Set
	// ClientCredentialsSupported with it, in oidc.DiscoveryConfig or in
	// AuthorizationServerMetadataConfig.
	ClientCredentials ClientSubjectResolver
}

func (c *Config) applyDefaults() error {
	if c.AuditEmitter == nil {
		c.AuditEmitter = audit.Discard()
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.AccessTokenLifespan == 0 {
		c.AccessTokenLifespan = DefaultAccessTokenLifespan
	}
	if c.RefreshTokenLifespan == 0 {
		c.RefreshTokenLifespan = DefaultRefreshTokenLifespan
	}
	if c.AuthorizeCodeLifespan == 0 {
		c.AuthorizeCodeLifespan = 10 * time.Minute
	}
	if c.IDTokenLifespan == 0 {
		c.IDTokenLifespan = time.Hour
	}
	if len(c.Secret) == 0 {
		c.Secret = make([]byte, 32)
		if _, err := rand.Read(c.Secret); err != nil {
			return fmt.Errorf("generate OAuth secret: %w", err)
		}
	}
	if len(c.Secret) != 32 {
		return fmt.Errorf("oauth secret must be exactly 32 bytes, got %d", len(c.Secret))
	}
	// Discovery publishes the issuer without a trailing slash, and clients compare
	// it to `iss` exactly.
	c.Issuer = strings.TrimRight(c.Issuer, "/")
	if c.Issuer == "" {
		return fmt.Errorf("oauth issuer is required")
	}
	if c.Audience == "" {
		c.Audience = c.Issuer + "/mcp"
	}
	if c.Store == nil {
		return fmt.Errorf("oauth store is required")
	}
	if c.KeyManager == nil {
		return fmt.Errorf("oauth key manager is required")
	}
	return nil
}
