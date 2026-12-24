// Package storage adapts consumer persistence to authelia.com/provider/oauth2 storage interfaces.
package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/handler/pkce"
	oauthstorage "authelia.com/provider/oauth2/storage"
)

const (
	SessionTypeAuthorizationCode = "authorization_code"
	SessionTypeAccessToken       = "access_token"
	SessionTypeRefreshToken      = "refresh_token"
	SessionTypePKCE              = "pkce"
	SessionTypeOIDC              = "oidc"
	SessionTypePKCEChallengeUsed = "pkce_challenge_used"
	SessionTypeOIDCNonceUsed     = "oidc_nonce_used"
)

// RefreshTokenGracePeriod is how long a used refresh token may be repeated, so
// that parallel refreshes on different replicas do not sign a client out. It
// ends early once a token issued for it is itself used. Any later repeat is
// treated as theft and revokes every token of the sign-in.
const RefreshTokenGracePeriod = 30 * time.Second

// rotatedPrefix marks the refresh_token row that holds the end of a used
// token's grace period in ExpiresAt. The colon keeps it apart from real token
// signatures, which are base64url.
const rotatedPrefix = "rotated:"

// SessionTypes returns every Session.Type the kit stores. A consumer's Store
// must accept all of them.
func SessionTypes() []string {
	return []string{
		SessionTypeAuthorizationCode,
		SessionTypeAccessToken,
		SessionTypeRefreshToken,
		SessionTypePKCE,
		SessionTypeOIDC,
		SessionTypePKCEChallengeUsed,
		SessionTypeOIDCNonceUsed,
	}
}

var (
	_ oauth2.Storage                     = (*Storage)(nil)
	_ hoauth2.CoreStorage                = (*Storage)(nil)
	_ pkce.Storage                       = (*Storage)(nil)
	_ openid.OpenIDConnectRequestStorage = (*Storage)(nil)
	_ oauthstorage.Transactional         = (*Storage)(nil)
)

// ErrNotFound indicates the requested client or session row does not exist.
var ErrNotFound = errors.New("oauth storage: not found")

// ErrNotAClientMetadataURL tells Storage that a client metadata resolver does
// not handle the requested client ID, so the usual unknown-client error stands.
var ErrNotAClientMetadataURL = errors.New("oauth storage: not a client metadata URL")

// ClientMetadataResolver resolves a client that the consumer's store does not
// hold. The kit uses it for Client ID Metadata Documents, where a client_id is
// an HTTPS URL rather than a registered identifier.
//
// ResolveClient must return ErrNotAClientMetadataURL when the ID is not one it
// handles; any other error means the ID was handled but could not be resolved.
type ClientMetadataResolver interface {
	ResolveClient(ctx context.Context, clientID string) (Client, error)
}

// Client is the persisted OAuth client shape required by Fosite.
type Client struct {
	ID            string
	Name          string
	RedirectURIs  []string
	GrantTypes    []string
	ResponseTypes []string
	Scopes        []string
	// Audience lists the resource URLs the client may request, as `audience` or
	// as RFC 8707 `resource`. A client with none is refused with invalid_target
	// when it names a resource.
	Audience         []string
	IsPublic         bool
	ClientSecretHash string
	TokenAuthMethod  string
	LogoURI          string
}

// Session stores the serializable Fosite request state.
type Session struct {
	Type      string
	Signature string
	ClientID  string
	RequestID string
	Scopes    []string
	Data      map[string]any
	Active    bool
	ExpiresAt *time.Time
}

// Store persists OAuth clients and sessions. Implementations must be safe for
// concurrent use.
type Store interface {
	GetClient(ctx context.Context, clientID string) (Client, error)
	SaveClient(ctx context.Context, client Client) error
	SaveSession(ctx context.Context, session Session) error
	GetSession(ctx context.Context, sessionType string, signature string) (Session, error)
	SetSessionActive(ctx context.Context, sessionType string, signature string, active bool) error
	DeleteSession(ctx context.Context, sessionType string, signature string) error
	DeleteSessionsByRequestID(ctx context.Context, sessionType string, requestID string) error
}

// TransactionalStore is the optional transaction interface used by Fosite
// during flows that require atomic storage semantics.
type TransactionalStore interface {
	BeginTX(ctx context.Context) (context.Context, error)
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

// Storage implements Fosite storage interfaces.
type Storage struct {
	store                  Store
	clientMetadataResolver ClientMetadataResolver
	now                    func() time.Time
}

// New creates a Fosite storage adapter.
func New(store Store) *Storage {
	return &Storage{store: store, now: time.Now}
}

// WithClientMetadataResolver returns a copy of Storage that resolves clients
// missing from the consumer's store through resolver. Use it to support Client
// ID Metadata Documents; the resolver is only consulted after a store miss, so
// registered clients always win.
func (s *Storage) WithClientMetadataResolver(resolver ClientMetadataResolver) *Storage {
	cloned := *s
	cloned.clientMetadataResolver = resolver
	return &cloned
}

// WithClock returns a copy of Storage that measures the refresh-token grace
// period with now.
func (s *Storage) WithClock(now func() time.Time) *Storage {
	cloned := *s
	cloned.now = now
	return &cloned
}

// GetClient loads an OAuth client by client_id.
func (s *Storage) GetClient(ctx context.Context, id string) (oauth2.Client, error) {
	client, err := s.store.GetClient(ctx, id)
	if err == nil {
		return clientWrapper{client: client}, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("query client: %w", err)
	}
	if s.clientMetadataResolver == nil {
		return nil, oauth2.ErrNotFound
	}

	resolved, resolveErr := s.clientMetadataResolver.ResolveClient(ctx, id)
	switch {
	case resolveErr == nil:
		return clientWrapper{client: resolved}, nil
	case errors.Is(resolveErr, ErrNotAClientMetadataURL):
		return nil, oauth2.ErrNotFound
	default:
		// The ID was a metadata URL but could not be resolved. Report an invalid
		// client rather than a server error, and keep the cause out of the
		// response body.
		return nil, oauth2.ErrInvalidClient.WithHint("client ID metadata document could not be resolved")
	}
}

// ClientAssertionJWTValid fails closed because JWT client authentication is
// not supported by the kit yet. Returning success here would disable JTI
// replay protection if private_key_jwt were enabled later.
func (*Storage) ClientAssertionJWTValid(context.Context, string, string) error {
	return oauth2.ErrJTIKnown
}

// SetClientAssertionJWT fails closed because JWT client authentication is not supported yet.
func (*Storage) SetClientAssertionJWT(context.Context, string, string, time.Time) error {
	return oauth2.ErrInvalidClient
}

// CreateClient returns ErrNotFound because dynamic client registration is handled
// through the kit's dedicated registration handler and Store.SaveClient.
func (*Storage) CreateClient(context.Context, oauth2.Client) error {
	return oauth2.ErrNotFound
}

// UpdateClient returns ErrNotFound because RFC 7592 client management is not handled here.
func (*Storage) UpdateClient(context.Context, string, oauth2.Client) error {
	return oauth2.ErrNotFound
}

// DeleteClient returns ErrNotFound because RFC 7592 client management is not handled here.
func (*Storage) DeleteClient(context.Context, string) error {
	return oauth2.ErrNotFound
}

type rotatedTokenKey struct{}

// BeginTX starts a transaction when the underlying store supports it. The
// context also carries the refresh token rotated in this flow, so the token
// issued next can record which one it replaces.
func (s *Storage) BeginTX(ctx context.Context) (context.Context, error) {
	ctx = context.WithValue(ctx, rotatedTokenKey{}, new(string))
	if txStore, ok := s.store.(TransactionalStore); ok {
		return txStore.BeginTX(ctx)
	}
	return ctx, nil
}

// Commit commits a transaction when the underlying store supports it.
func (s *Storage) Commit(ctx context.Context) error {
	if txStore, ok := s.store.(TransactionalStore); ok {
		return txStore.Commit(ctx)
	}
	return nil
}

// Rollback rolls back a transaction when the underlying store supports it.
func (s *Storage) Rollback(ctx context.Context) error {
	if txStore, ok := s.store.(TransactionalStore); ok {
		return txStore.Rollback(ctx)
	}
	return nil
}

func (s *Storage) CreateAuthorizeCodeSession(ctx context.Context, code string, request oauth2.Requester) error {
	return s.createSession(ctx, SessionTypeAuthorizationCode, code, request)
}

func (s *Storage) GetAuthorizeCodeSession(ctx context.Context, code string, session oauth2.Session) (oauth2.Requester, error) {
	return s.getSession(ctx, SessionTypeAuthorizationCode, code, session)
}

func (s *Storage) InvalidateAuthorizeCodeSession(ctx context.Context, code string) error {
	if err := s.store.SetSessionActive(ctx, SessionTypeAuthorizationCode, code, false); err != nil {
		return fmt.Errorf("invalidate authorize code: %w", err)
	}
	return nil
}

func (s *Storage) CreateAccessTokenSession(ctx context.Context, signature string, request oauth2.Requester) error {
	return s.createSession(ctx, SessionTypeAccessToken, signature, request)
}

func (s *Storage) GetAccessTokenSession(ctx context.Context, signature string, session oauth2.Session) (oauth2.Requester, error) {
	return s.getSession(ctx, SessionTypeAccessToken, signature, session)
}

func (s *Storage) DeleteAccessTokenSession(ctx context.Context, signature string) error {
	return s.deleteSession(ctx, SessionTypeAccessToken, signature)
}

// CreateRefreshTokenSession stores a refresh token together with the access
// token issued beside it and the refresh token it replaces.
func (s *Storage) CreateRefreshTokenSession(ctx context.Context, signature string, accessSignature string, request oauth2.Requester) error {
	link := refreshTokenLink{AccessSignature: accessSignature}
	if rotated, ok := ctx.Value(rotatedTokenKey{}).(*string); ok {
		link.RotatedFrom = *rotated
	}
	return s.createLinkedSession(ctx, SessionTypeRefreshToken, signature, request, link)
}

// GetRefreshTokenSession returns oauth2.ErrInactiveToken with the request for a
// used refresh token that may no longer be repeated. The provider then revokes
// every token of the sign-in.
func (s *Storage) GetRefreshTokenSession(ctx context.Context, signature string, session oauth2.Session) (oauth2.Requester, error) {
	return s.getSession(ctx, SessionTypeRefreshToken, signature, session)
}

func (s *Storage) DeleteRefreshTokenSession(ctx context.Context, signature string) error {
	return s.deleteSession(ctx, SessionTypeRefreshToken, signature)
}

func (s *Storage) UpdateRefreshTokenSession(ctx context.Context, signature string, request oauth2.Requester) error {
	row, err := s.refreshTokenRow(ctx, signature)
	if err != nil {
		return err
	}
	stored, err := unmarshalStoredRequestData(row.Data)
	if err != nil {
		return err
	}
	return s.createLinkedSession(ctx, SessionTypeRefreshToken, signature, request, stored.refreshTokenLink)
}

// RotateRefreshToken marks a refresh token as used and deletes the access token
// issued beside it. The used row stays, so a later repeat is recognised by every
// replica. A repeat within the grace period succeeds and does not extend it.
func (s *Storage) RotateRefreshToken(ctx context.Context, requestID string, signature string) error {
	row, err := s.refreshTokenRow(ctx, signature)
	if err != nil {
		return err
	}
	if row.Active {
		if err := s.useRefreshToken(ctx, requestID, row); err != nil {
			return err
		}
	} else if repeatable, err := s.refreshTokenRepeatable(ctx, signature); err != nil {
		return err
	} else if !repeatable {
		return oauth2.ErrInactiveToken
	}
	if rotated, ok := ctx.Value(rotatedTokenKey{}).(*string); ok {
		*rotated = signature
	}
	return nil
}

func (s *Storage) useRefreshToken(ctx context.Context, requestID string, row Session) error {
	stored, err := unmarshalStoredRequestData(row.Data)
	if err != nil {
		return err
	}

	// The grace period is recorded before the token is marked used, so a parallel
	// refresh never sees a used token without one.
	grace := row
	grace.Signature = rotatedPrefix + row.Signature
	graceEnds := s.now().UTC().Add(RefreshTokenGracePeriod)
	grace.ExpiresAt = &graceEnds
	if err := s.store.SaveSession(ctx, grace); err != nil {
		// A parallel refresh may have recorded it first.
		if repeatable, lookupErr := s.refreshTokenRepeatable(ctx, row.Signature); lookupErr != nil || !repeatable {
			return fmt.Errorf("rotate: record grace period: %w", err)
		}
	}
	if err := s.store.SetSessionActive(ctx, SessionTypeRefreshToken, row.Signature, false); err != nil {
		return fmt.Errorf("rotate: mark refresh token used: %w", err)
	}
	if stored.RotatedFrom != "" {
		if err := s.deleteSession(ctx, SessionTypeRefreshToken, rotatedPrefix+stored.RotatedFrom); err != nil {
			return fmt.Errorf("rotate: end previous grace period: %w", err)
		}
	}

	// Rows written before v0.8.0 do not name their access token.
	if stored.AccessSignature == "" {
		err = s.store.DeleteSessionsByRequestID(ctx, SessionTypeAccessToken, requestID)
	} else {
		err = s.deleteSession(ctx, SessionTypeAccessToken, stored.AccessSignature)
	}
	if err != nil {
		return fmt.Errorf("rotate: delete access tokens: %w", err)
	}
	return nil
}

func (s *Storage) refreshTokenRow(ctx context.Context, signature string) (Session, error) {
	row, err := s.store.GetSession(ctx, SessionTypeRefreshToken, signature)
	if errors.Is(err, ErrNotFound) {
		return Session{}, oauth2.ErrNotFound
	}
	if err != nil {
		return Session{}, fmt.Errorf("query refresh token: %w", err)
	}
	return row, nil
}

// refreshTokenRepeatable reports whether a used refresh token is still in its
// grace period. Consumers revoke by marking rows inactive, which ends it.
func (s *Storage) refreshTokenRepeatable(ctx context.Context, signature string) (bool, error) {
	grace, err := s.store.GetSession(ctx, SessionTypeRefreshToken, rotatedPrefix+signature)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("query refresh token grace period: %w", err)
	}
	return grace.Active && grace.ExpiresAt != nil && s.now().Before(*grace.ExpiresAt), nil
}

func (s *Storage) RevokeAccessToken(ctx context.Context, requestID string) error {
	return s.store.DeleteSessionsByRequestID(ctx, SessionTypeAccessToken, requestID)
}

func (s *Storage) RevokeRefreshToken(ctx context.Context, requestID string) error {
	return s.store.DeleteSessionsByRequestID(ctx, SessionTypeRefreshToken, requestID)
}

func (s *Storage) RevokeRefreshTokenMaybeGracePeriod(ctx context.Context, requestID string, _ string) error {
	return s.RevokeRefreshToken(ctx, requestID)
}

func (s *Storage) CreatePKCERequestSession(ctx context.Context, signature string, requester oauth2.Requester) error {
	return s.createSession(ctx, SessionTypePKCE, signature, requester)
}

func (s *Storage) GetPKCERequestSession(ctx context.Context, signature string, session oauth2.Session) (oauth2.Requester, error) {
	return s.getSession(ctx, SessionTypePKCE, signature, session)
}

func (s *Storage) DeletePKCERequestSession(ctx context.Context, signature string) error {
	return s.deleteSession(ctx, SessionTypePKCE, signature)
}

func (s *Storage) SetPKCEChallengeUsed(ctx context.Context, clientID, challenge string, expiresAt time.Time) error {
	return s.markOneTimeValueUsed(ctx, SessionTypePKCEChallengeUsed, clientID, challenge, expiresAt, oauth2.ErrPKCEChallengeReused)
}

func (s *Storage) CreateOpenIDConnectSession(ctx context.Context, authorizeCode string, requester oauth2.Requester) error {
	return s.createSession(ctx, SessionTypeOIDC, authorizeCode, requester)
}

func (s *Storage) GetOpenIDConnectSession(
	ctx context.Context, authorizeCode string, requester oauth2.Requester,
) (oauth2.Requester, error) {
	return s.getSession(ctx, SessionTypeOIDC, authorizeCode, requester.GetSession())
}

func (s *Storage) DeleteOpenIDConnectSession(ctx context.Context, authorizeCode string) error {
	return s.deleteSession(ctx, SessionTypeOIDC, authorizeCode)
}

func (s *Storage) SetOpenIDConnectNonceUsed(ctx context.Context, clientID, nonce string, expiresAt time.Time) error {
	return s.markOneTimeValueUsed(ctx, SessionTypeOIDCNonceUsed, clientID, nonce, expiresAt, oauth2.ErrOpenIDConnectNonceReused)
}

func (s *Storage) markOneTimeValueUsed(
	ctx context.Context,
	sessionType string,
	clientID string,
	value string,
	expiresAt time.Time,
	reusedErr error,
) error {
	sum := sha256.Sum256([]byte(clientID + "\x00" + value))
	sig := hex.EncodeToString(sum[:])

	existing, err := s.store.GetSession(ctx, sessionType, sig)
	if err == nil {
		if existing.ExpiresAt == nil || existing.ExpiresAt.After(time.Now().UTC()) {
			return reusedErr
		}
	} else if !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("query %s: %w", sessionType, err)
	}

	exp := expiresAt.UTC()
	return s.store.SaveSession(ctx, Session{
		Type:      sessionType,
		Signature: sig,
		ClientID:  clientID,
		Active:    true,
		ExpiresAt: &exp,
	})
}

func (s *Storage) createSession(ctx context.Context, sessionType string, signature string, requester oauth2.Requester) error {
	return s.createLinkedSession(ctx, sessionType, signature, requester, refreshTokenLink{})
}

func (s *Storage) createLinkedSession(
	ctx context.Context, sessionType string, signature string, requester oauth2.Requester, link refreshTokenLink,
) error {
	data, err := marshalRequestData(requester, link)
	if err != nil {
		return fmt.Errorf("marshal session: %w", err)
	}

	session := Session{
		Type:      sessionType,
		Signature: signature,
		ClientID:  requester.GetClient().GetID(),
		RequestID: requester.GetID(),
		Scopes:    append([]string{}, requester.GetGrantedScopes()...),
		Data:      data,
		Active:    true,
	}
	if expiresAt := sessionExpiresAt(sessionType, requester.GetSession()); !expiresAt.IsZero() {
		session.ExpiresAt = &expiresAt
	}
	return s.store.SaveSession(ctx, session)
}

func sessionExpiresAt(sessionType string, session oauth2.Session) time.Time {
	if session == nil {
		return time.Time{}
	}
	expiresAt := session.GetExpiresAt(sessionTokenType(sessionType))
	if !expiresAt.IsZero() {
		return expiresAt
	}
	return session.GetExpiresAt(oauth2.AccessToken)
}

func sessionTokenType(sessionType string) oauth2.TokenType {
	switch sessionType {
	case SessionTypeAuthorizationCode, SessionTypePKCE, SessionTypeOIDC:
		return oauth2.AuthorizeCode
	case SessionTypeRefreshToken:
		return oauth2.RefreshToken
	default:
		return oauth2.AccessToken
	}
}

func (s *Storage) getSession(ctx context.Context, sessionType string, signature string, session oauth2.Session) (oauth2.Requester, error) {
	row, err := s.store.GetSession(ctx, sessionType, signature)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, oauth2.ErrNotFound
		}
		return nil, fmt.Errorf("query session: %w", err)
	}

	requester, err := s.rowToRequester(ctx, row, session)
	if err != nil {
		return nil, err
	}

	if !row.Active {
		switch sessionType {
		case SessionTypeAuthorizationCode:
			return requester, oauth2.ErrInvalidatedAuthorizeCode
		case SessionTypeRefreshToken:
			repeatable, err := s.refreshTokenRepeatable(ctx, signature)
			if err != nil {
				return nil, err
			}
			if !repeatable {
				return requester, oauth2.ErrInactiveToken
			}
			return requester, nil
		default:
			return nil, oauth2.ErrNotFound
		}
	}
	return requester, nil
}

func (s *Storage) deleteSession(ctx context.Context, sessionType string, signature string) error {
	if err := s.store.DeleteSession(ctx, sessionType, signature); err != nil {
		return fmt.Errorf("delete session: %w", err)
	}
	return nil
}

func (s *Storage) rowToRequester(ctx context.Context, row Session, session oauth2.Session) (*oauth2.Request, error) {
	stored, err := unmarshalStoredRequestData(row.Data)
	if err != nil {
		return nil, err
	}
	if session != nil && stored.Session != nil {
		data, err := json.Marshal(upgradeLegacySession(stored.Session))
		if err != nil {
			return nil, fmt.Errorf("re-marshal session data: %w", err)
		}
		if err := json.Unmarshal(data, session); err != nil {
			return nil, fmt.Errorf("unmarshal session data: %w", err)
		}
	}

	client, err := s.GetClient(ctx, row.ClientID)
	if err != nil {
		return nil, fmt.Errorf("lookup client for session: %w", err)
	}

	grantedScopes := oauth2.Arguments(row.Scopes)
	if len(stored.GrantedScopes) > 0 {
		grantedScopes = append(oauth2.Arguments{}, stored.GrantedScopes...)
	}
	requestedScopes := append(oauth2.Arguments{}, grantedScopes...)
	if len(stored.RequestedScopes) > 0 {
		requestedScopes = append(oauth2.Arguments{}, stored.RequestedScopes...)
	}

	// Rows written before v0.8.0 recorded the resource only as the audience.
	grantedResource := stored.GrantedResource
	if len(grantedResource) == 0 {
		grantedResource = stored.GrantedAudience
	}

	requestedAt := stored.RequestedAt
	if requestedAt.IsZero() {
		requestedAt = time.Now().UTC()
	}
	return &oauth2.Request{
		ID:                row.RequestID,
		RequestedAt:       requestedAt,
		Client:            client,
		Session:           session,
		GrantedScope:      grantedScopes,
		RequestedScope:    requestedScopes,
		RequestedAudience: append(oauth2.Arguments{}, stored.RequestedAudience...),
		GrantedAudience:   append(oauth2.Arguments{}, stored.GrantedAudience...),
		RequestedResource: append(oauth2.Arguments{}, stored.RequestedResource...),
		GrantedResource:   append(oauth2.Arguments{}, grantedResource...),
		Form:              cloneValues(stored.Form),
	}, nil
}

// upgradeLegacySession rewrites session data stored before v0.7.0, when the
// provider was ory/fosite, into the form the current provider reads. Fosite
// stored the ID token dates as RFC 3339 strings, with the zero time for an unset
// date, and kept the request time in the claims as `rat`. A value that is not
// such a date is passed on unchanged, so the provider still refuses it.
func upgradeLegacySession(session map[string]any) map[string]any {
	claims, ok := session["id_token_claims"].(map[string]any)
	if !ok {
		return session
	}
	session, claims = maps.Clone(session), maps.Clone(claims)
	session["id_token_claims"] = claims

	for _, name := range []string{"exp", "iat", "auth_time"} {
		date, ok := legacyDate(claims[name])
		if !ok {
			continue
		}
		if date.IsZero() {
			delete(claims, name)
			continue
		}
		// Whole seconds round down, so an expiry never moves later.
		claims[name] = date.Unix()
	}

	if requestedAt, ok := claims["rat"]; ok {
		if _, exists := session["requested_at"]; !exists {
			session["requested_at"] = requestedAt
		}
		delete(claims, "rat")
	}
	return session
}

func legacyDate(value any) (time.Time, bool) {
	text, ok := value.(string)
	if !ok {
		return time.Time{}, false
	}
	date, err := time.Parse(time.RFC3339Nano, text)
	return date, err == nil
}

type clientWrapper struct {
	client Client
}

func (c clientWrapper) GetID() string { return c.client.ID }
func (c clientWrapper) GetClientSecret() oauth2.ClientSecret {
	if c.client.ClientSecretHash == "" {
		return nil
	}
	return oauth2.NewBCryptClientSecret(c.client.ClientSecretHash)
}
func (c clientWrapper) GetClientSecretPlainText() ([]byte, bool, error) {
	return nil, c.client.ClientSecretHash != "", nil
}
func (c clientWrapper) GetRedirectURIs() []string {
	return append([]string{}, c.client.RedirectURIs...)
}
func (c clientWrapper) GetGrantTypes() oauth2.Arguments {
	return append(oauth2.Arguments{}, c.client.GrantTypes...)
}
func (c clientWrapper) GetResponseTypes() oauth2.Arguments {
	return append(oauth2.Arguments{}, c.client.ResponseTypes...)
}
func (c clientWrapper) GetScopes() oauth2.Arguments {
	return append(oauth2.Arguments{}, c.client.Scopes...)
}
func (c clientWrapper) GetAudience() oauth2.Arguments {
	return append(oauth2.Arguments{}, c.client.Audience...)
}
func (c clientWrapper) GetResource() oauth2.Arguments {
	return append(oauth2.Arguments{}, c.client.Audience...)
}
func (c clientWrapper) IsPublic() bool { return c.client.IsPublic }

// refreshTokenLink ties a refresh token to the access token issued beside it and
// to the refresh token it replaced.
type refreshTokenLink struct {
	AccessSignature string `json:"accessSignature,omitempty"`
	RotatedFrom     string `json:"rotatedFrom,omitempty"`
}

type storedRequestData struct {
	refreshTokenLink

	Session           map[string]any      `json:"session,omitempty"`
	Form              map[string][]string `json:"form,omitempty"`
	RequestedAt       time.Time           `json:"requestedAt,omitempty"`
	RequestedScopes   []string            `json:"requestedScopes,omitempty"`
	GrantedScopes     []string            `json:"grantedScopes,omitempty"`
	RequestedAudience []string            `json:"requestedAudience,omitempty"`
	GrantedAudience   []string            `json:"grantedAudience,omitempty"`
	RequestedResource []string            `json:"requestedResource,omitempty"`
	GrantedResource   []string            `json:"grantedResource,omitempty"`
}

func marshalRequestData(requester oauth2.Requester, link refreshTokenLink) (map[string]any, error) {
	stored := storedRequestData{
		refreshTokenLink:  link,
		RequestedAt:       requester.GetRequestedAt(),
		RequestedScopes:   append([]string{}, requester.GetRequestedScopes()...),
		GrantedScopes:     append([]string{}, requester.GetGrantedScopes()...),
		RequestedAudience: append([]string{}, requester.GetRequestedAudience()...),
		GrantedAudience:   append([]string{}, requester.GetGrantedAudience()...),
		RequestedResource: append([]string{}, requester.GetRequestedResource()...),
		GrantedResource:   append([]string{}, requester.GetGrantedResource()...),
		Form:              map[string][]string{},
	}
	if stored.RequestedAt.IsZero() {
		stored.RequestedAt = time.Now().UTC()
	}
	for key, values := range sanitizeRequestForm(requester.GetRequestForm()) {
		stored.Form[key] = append([]string{}, values...)
	}
	if requester.GetSession() != nil {
		session, err := marshalJSONMap(requester.GetSession())
		if err != nil {
			return nil, err
		}
		stored.Session = session
	}
	return marshalJSONMap(stored)
}

func unmarshalStoredRequestData(data map[string]any) (*storedRequestData, error) {
	if len(data) == 0 {
		return &storedRequestData{Form: map[string][]string{}}, nil
	}
	if _, ok := data["session"]; !ok {
		return &storedRequestData{Session: data, Form: map[string][]string{}}, nil
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	var stored storedRequestData
	if err := json.Unmarshal(raw, &stored); err != nil {
		return nil, fmt.Errorf("unmarshal stored request data: %w", err)
	}
	if stored.Form == nil {
		stored.Form = map[string][]string{}
	}
	return &stored, nil
}

func marshalJSONMap(value any) (map[string]any, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var result map[string]any
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, err
	}
	return result, nil
}

func cloneValues(values map[string][]string) url.Values {
	cloned := url.Values{}
	for key, value := range values {
		cloned[key] = append([]string{}, value...)
	}
	return cloned
}

func sanitizeRequestForm(values url.Values) url.Values {
	sensitive := map[string]struct{}{
		"client_secret": {},
		"code_verifier": {},
		"password":      {},
		"refresh_token": {},
		"token":         {},
	}
	clean := url.Values{}
	for key, value := range values {
		if _, ok := sensitive[key]; ok {
			continue
		}
		clean[key] = append([]string{}, value...)
	}
	return clean
}

// ScopesFromString converts a space-separated scope string to a slice.
func ScopesFromString(scopes string) []string {
	return strings.Fields(scopes)
}
