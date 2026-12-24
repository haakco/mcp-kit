package oauth

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
)

// ClientSubjectResolver returns the user that a confidential client acts as when
// it signs in with the client credentials grant. It runs after the client has
// authenticated and its request was accepted.
//
// Return an error for a client that may not sign in now, for example because its
// owner is disabled. An OAuth error such as oauth2.ErrUnauthorizedClient reaches
// the client; any other error is reported as server_error, without its text.
//
// Subject.GrantedScopes is not used. The client's own scopes are the only list.
type ClientSubjectResolver func(ctx context.Context, clientID string) (Subject, error)

// clientCredentialsHandler adds scope narrowing and the user to the library's
// client credentials grant. The library refuses public clients, which includes
// every metadata document client, and clients without the grant type.
type clientCredentialsHandler struct {
	*hoauth2.ClientCredentialsGrantHandler
	resolve  ClientSubjectResolver
	audience string
}

func clientCredentialsFactory(resolve ClientSubjectResolver, audience string) compose.Factory {
	return func(config oauth2.Configurator, storage any, strategy any) any {
		handler, ok := compose.OAuth2ClientCredentialsGrantFactory(config, storage, strategy).(*hoauth2.ClientCredentialsGrantHandler)
		if !ok {
			panic("oauth: unexpected client credentials handler type")
		}
		return &clientCredentialsHandler{ClientCredentialsGrantHandler: handler, resolve: resolve, audience: audience}
	}
}

// HandleTokenEndpointRequest accepts a client credentials request and makes the
// client's user its subject.
func (h *clientCredentialsHandler) HandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) error {
	client := request.GetClient()
	// The library refuses a request with any scope the client does not hold, but
	// clients commonly ask for every scope the server advertises.
	request.SetRequestedScopes(heldScopes(client.GetScopes(), request.GetRequestedScopes()))
	// A request that names no target gets the provider's audience, so the client
	// must be allowed to use it.
	if len(request.GetRequestedAudience()) == 0 && len(request.GetRequestedResource()) == 0 {
		request.SetRequestedAudience(oauth2.Arguments{h.audience})
	}

	if err := h.ClientCredentialsGrantHandler.HandleTokenEndpointRequest(ctx, request); err != nil {
		return err
	}
	if len(request.GetRequestedScopes()) == 0 {
		return oauth2.ErrInvalidScope.WithHint("The OAuth 2.0 Client holds none of the requested scopes.")
	}

	subject, err := h.resolve(ctx, client.GetID())
	if err != nil {
		return clientSubjectError(err)
	}
	if strings.TrimSpace(subject.ID) == "" {
		return oauth2.ErrServerError.WithDebug("The client subject resolver returned no user.")
	}

	session := NewSession(subject)
	session.SetExpiresAt(oauth2.AccessToken, request.GetSession().GetExpiresAt(oauth2.AccessToken))
	request.SetSession(session)
	for _, scope := range request.GetRequestedScopes() {
		request.GrantScope(scope)
	}
	return nil
}

// heldScopes returns the requested scopes that the client holds, or all it holds
// when it requested none.
func heldScopes(held, requested oauth2.Arguments) oauth2.Arguments {
	if len(requested) == 0 {
		return held
	}
	return slices.DeleteFunc(slices.Clone(requested), func(scope string) bool {
		return !slices.Contains(held, scope)
	})
}

func clientSubjectError(err error) error {
	if _, ok := oauth2.AsRFC6749Error(err); ok {
		return err
	}
	return oauth2.ErrServerError.WithWrap(fmt.Errorf("resolve client subject: %w", err))
}
