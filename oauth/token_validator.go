package oauth

import (
	"context"

	"authelia.com/provider/oauth2"
)

// TokenIntrospector validates OAuth bearer tokens. OAuth2 providers implement this interface.
type TokenIntrospector interface {
	IntrospectToken(context.Context, string, oauth2.TokenUse, oauth2.Session, ...string) (
		oauth2.TokenUse,
		oauth2.AccessRequester,
		error,
	)
}

// PATAuthResult contains the identity and scopes resolved from a PAT.
type PATAuthResult struct {
	UserID      string
	TokenID     string
	ScopeType   string
	ScopeTarget string
	Scopes      []string
}

// TokenValidator validates personal access tokens.
type TokenValidator interface {
	ValidateAndResolve(ctx context.Context, rawToken string) (*PATAuthResult, error)
	RecordUsage(ctx context.Context, tokenID string)
}
