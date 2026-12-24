package storage_test

import (
	"context"
	"errors"
	"net/url"
	"sync"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	oidcsession "authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/handler/pkce"
	oauthstorage "authelia.com/provider/oauth2/storage"

	"github.com/haakco/mcp-kit/oauth/storage"
)

func TestStorageInterfaceCompliance(t *testing.T) {
	var _ oauth2.Storage = storage.New(storage.NewMemoryStore())
	var _ hoauth2.CoreStorage = storage.New(storage.NewMemoryStore())
	var _ pkce.Storage = storage.New(storage.NewMemoryStore())
	var _ oidcsession.OpenIDConnectRequestStorage = storage.New(storage.NewMemoryStore())
	var _ oauthstorage.Transactional = storage.New(storage.NewMemoryStore())
}

func TestStorageClientAssertionJWTFailsClosed(t *testing.T) {
	store := storage.New(storage.NewMemoryStore())

	if err := store.ClientAssertionJWTValid(t.Context(), "client-id", "jti"); !errors.Is(err, oauth2.ErrJTIKnown) {
		t.Fatalf("ClientAssertionJWTValid() error = %v, want ErrJTIKnown", err)
	}
	if err := store.SetClientAssertionJWT(t.Context(), "client-id", "jti", time.Now()); !errors.Is(err, oauth2.ErrInvalidClient) {
		t.Fatalf("SetClientAssertionJWT() error = %v, want ErrInvalidClient", err)
	}
}

func TestMemoryStoreClientLogoURIRoundtrip(t *testing.T) {
	memory := storage.NewMemoryStore()

	if err := memory.SaveClient(t.Context(), storage.Client{
		ID:       "logo-client",
		Name:     "Logo Client",
		LogoURI:  "https://assets.example.test/logo.png",
		IsPublic: true,
	}); err != nil {
		t.Fatalf("SaveClient() error = %v", err)
	}

	client, err := memory.GetClient(t.Context(), "logo-client")
	if err != nil {
		t.Fatalf("GetClient() error = %v", err)
	}
	if client.LogoURI != "https://assets.example.test/logo.png" {
		t.Fatalf("LogoURI = %q, want saved logo", client.LogoURI)
	}
}

func TestStorageAuthCodeRoundtrip(t *testing.T) {
	store := newTestStorage(t)
	requester := newRequester("auth-request", "auth-subject", "openid", "skills.read")

	if err := store.CreateAuthorizeCodeSession(t.Context(), "auth-code", requester); err != nil {
		t.Fatalf("CreateAuthorizeCodeSession() error = %v", err)
	}

	session := &oidcsession.DefaultSession{}
	loaded, err := store.GetAuthorizeCodeSession(t.Context(), "auth-code", session)
	if err != nil {
		t.Fatalf("GetAuthorizeCodeSession() error = %v", err)
	}
	assertRequesterRoundtrip(t, loaded, session, requester)

	if err := store.InvalidateAuthorizeCodeSession(t.Context(), "auth-code"); err != nil {
		t.Fatalf("InvalidateAuthorizeCodeSession() error = %v", err)
	}
	if _, err := store.GetAuthorizeCodeSession(t.Context(), "auth-code", &oidcsession.DefaultSession{}); !errors.Is(err, oauth2.ErrInvalidatedAuthorizeCode) {
		t.Fatalf("GetAuthorizeCodeSession() after invalidate error = %v, want ErrInvalidatedAuthorizeCode", err)
	}
}

func TestStorageAccessTokenRoundtrip(t *testing.T) {
	store := newTestStorage(t)
	requester := newRequester("access-request", "access-subject", "skills.read")

	if err := store.CreateAccessTokenSession(t.Context(), "access-signature", requester); err != nil {
		t.Fatalf("CreateAccessTokenSession() error = %v", err)
	}

	session := &oidcsession.DefaultSession{}
	loaded, err := store.GetAccessTokenSession(t.Context(), "access-signature", session)
	if err != nil {
		t.Fatalf("GetAccessTokenSession() error = %v", err)
	}
	assertRequesterRoundtrip(t, loaded, session, requester)

	if err := store.DeleteAccessTokenSession(t.Context(), "access-signature"); err != nil {
		t.Fatalf("DeleteAccessTokenSession() error = %v", err)
	}
	if _, err := store.GetAccessTokenSession(t.Context(), "access-signature", &oidcsession.DefaultSession{}); !errors.Is(err, oauth2.ErrNotFound) {
		t.Fatalf("GetAccessTokenSession() after delete error = %v, want ErrNotFound", err)
	}
}

func TestStorageRefreshTokenRotation(t *testing.T) {
	store := newTestStorage(t)
	requester := newRequester("refresh-request", "refresh-subject", "openid", "skills.read")

	if err := store.CreateAccessTokenSession(t.Context(), "access-old", requester); err != nil {
		t.Fatalf("CreateAccessTokenSession() error = %v", err)
	}
	if err := store.CreateRefreshTokenSession(t.Context(), "refresh-old", "", requester); err != nil {
		t.Fatalf("CreateRefreshTokenSession() error = %v", err)
	}

	if err := store.RotateRefreshToken(t.Context(), requester.GetID(), "refresh-old"); err != nil {
		t.Fatalf("RotateRefreshToken() error = %v", err)
	}

	if _, err := store.GetAccessTokenSession(t.Context(), "access-old", &oidcsession.DefaultSession{}); !errors.Is(err, oauth2.ErrNotFound) {
		t.Fatalf("old access token error = %v, want ErrNotFound", err)
	}
	if _, err := store.GetRefreshTokenSession(t.Context(), "refresh-old", &oidcsession.DefaultSession{}); err != nil {
		t.Fatalf("old refresh token error = %v, want it repeatable in the grace period", err)
	}
	later := store.WithClock(func() time.Time { return time.Now().Add(storage.RefreshTokenGracePeriod) })
	reused, err := later.GetRefreshTokenSession(t.Context(), "refresh-old", &oidcsession.DefaultSession{})
	if !errors.Is(err, oauth2.ErrInactiveToken) || reused == nil {
		t.Fatalf("old refresh token = %v, %v after the grace period, want the request and ErrInactiveToken", reused, err)
	}

	if err := store.CreateRefreshTokenSession(t.Context(), "refresh-new", "", requester); err != nil {
		t.Fatalf("CreateRefreshTokenSession() replacement error = %v", err)
	}
	if _, err := store.GetRefreshTokenSession(t.Context(), "refresh-new", &oidcsession.DefaultSession{}); err != nil {
		t.Fatalf("replacement refresh lookup error = %v", err)
	}
}

// Consumers revoke an app by marking all its rows inactive, which must also end
// the grace period of a token used moments before.
func TestStorageRevocationEndsGracePeriod(t *testing.T) {
	memory := newTestMemoryStore(t)
	store := storage.New(memory)
	requester := newRequester("refresh-request", "refresh-subject", "openid", "skills.read")
	if err := store.CreateRefreshTokenSession(t.Context(), "refresh", "", requester); err != nil {
		t.Fatalf("CreateRefreshTokenSession() error = %v", err)
	}
	if err := store.RotateRefreshToken(t.Context(), requester.GetID(), "refresh"); err != nil {
		t.Fatalf("RotateRefreshToken() error = %v", err)
	}
	if err := memory.SetSessionActive(t.Context(), storage.SessionTypeRefreshToken, "rotated:refresh", false); err != nil {
		t.Fatalf("SetSessionActive() error = %v", err)
	}

	if _, err := store.GetRefreshTokenSession(t.Context(), "refresh", &oidcsession.DefaultSession{}); !errors.Is(err, oauth2.ErrInactiveToken) {
		t.Errorf("GetRefreshTokenSession() error = %v, want ErrInactiveToken", err)
	}
	if err := store.RotateRefreshToken(t.Context(), requester.GetID(), "refresh"); !errors.Is(err, oauth2.ErrInactiveToken) {
		t.Errorf("RotateRefreshToken() error = %v, want ErrInactiveToken", err)
	}
}

// insertOnlyStore refuses to save a row twice, as a unique index does. Its first
// refresh token stays active until both replicas have read it.
type insertOnlyStore struct {
	*storage.MemoryStore
	readers sync.WaitGroup
}

func (s *insertOnlyStore) SaveSession(ctx context.Context, row storage.Session) error {
	if _, err := s.GetSession(ctx, row.Type, row.Signature); err == nil {
		return errors.New("duplicate key")
	}
	return s.MemoryStore.SaveSession(ctx, row)
}

func (s *insertOnlyStore) SetSessionActive(ctx context.Context, sessionType, signature string, active bool) error {
	s.readers.Done()
	s.readers.Wait()
	return s.MemoryStore.SetSessionActive(ctx, sessionType, signature, active)
}

func TestStorageRotatesOnceForParallelReplicas(t *testing.T) {
	memory := &insertOnlyStore{MemoryStore: newTestMemoryStore(t)}
	memory.readers.Add(2)
	requester := newRequester("refresh-request", "refresh-subject", "openid", "skills.read")
	if err := storage.New(memory).CreateRefreshTokenSession(t.Context(), "refresh", "access", requester); err != nil {
		t.Fatalf("CreateRefreshTokenSession() error = %v", err)
	}

	results := make(chan error, 2)
	for range 2 {
		go func() { results <- storage.New(memory).RotateRefreshToken(t.Context(), requester.GetID(), "refresh") }()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Errorf("RotateRefreshToken() error = %v, want both to succeed", err)
		}
	}
}

func TestStoragePersistsTokenTypeSpecificExpiry(t *testing.T) {
	memory := newTestMemoryStore(t)
	store := storage.New(memory)
	accessExpiry := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	refreshExpiry := time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second)
	requester := newRequesterWithExpiries("expiry-request", "expiry-subject", accessExpiry, refreshExpiry, "skills.read")

	if err := store.CreateAccessTokenSession(t.Context(), "access-expiry", requester); err != nil {
		t.Fatalf("CreateAccessTokenSession() error = %v", err)
	}
	if err := store.CreateRefreshTokenSession(t.Context(), "refresh-expiry", "", requester); err != nil {
		t.Fatalf("CreateRefreshTokenSession() error = %v", err)
	}

	accessRow, err := memory.GetSession(t.Context(), storage.SessionTypeAccessToken, "access-expiry")
	if err != nil {
		t.Fatalf("GetSession(access) error = %v", err)
	}
	refreshRow, err := memory.GetSession(t.Context(), storage.SessionTypeRefreshToken, "refresh-expiry")
	if err != nil {
		t.Fatalf("GetSession(refresh) error = %v", err)
	}
	assertSessionExpiry(t, accessRow, accessExpiry)
	assertSessionExpiry(t, refreshRow, refreshExpiry)
}

func newTestStorage(t *testing.T) *storage.Storage {
	return storage.New(newTestMemoryStore(t))
}

func newTestMemoryStore(t *testing.T) *storage.MemoryStore {
	t.Helper()

	memory := storage.NewMemoryStore()
	if err := memory.SaveClient(t.Context(), storage.Client{
		ID:            "client-id",
		Name:          "Test Client",
		RedirectURIs:  []string{"http://127.0.0.1/callback"},
		GrantTypes:    []string{"authorization_code", "refresh_token"},
		ResponseTypes: []string{"code"},
		Scopes:        []string{"openid", "skills.read", "skills.write"},
		IsPublic:      true,
	}); err != nil {
		t.Fatalf("SaveClient() error = %v", err)
	}

	return memory
}

func newRequester(id string, subject string, scopes ...string) oauth2.Requester {
	return newRequesterWithExpiries(
		id,
		subject,
		time.Now().UTC().Add(time.Hour).Truncate(time.Second),
		time.Time{},
		scopes...,
	)
}

func newRequesterWithExpiries(
	id string,
	subject string,
	accessExpiry time.Time,
	refreshExpiry time.Time,
	scopes ...string,
) oauth2.Requester {
	expiresAt := map[oauth2.TokenType]time.Time{
		oauth2.AccessToken: accessExpiry,
	}
	if !refreshExpiry.IsZero() {
		expiresAt[oauth2.RefreshToken] = refreshExpiry
	}
	session := &oidcsession.DefaultSession{
		Subject:   subject,
		Username:  "roundtrip@example.com",
		ExpiresAt: expiresAt,
	}
	return &oauth2.Request{
		ID:                id,
		Client:            &testClient{id: "client-id"},
		Session:           session,
		RequestedScope:    oauth2.Arguments(scopes),
		GrantedScope:      oauth2.Arguments(scopes),
		RequestedAudience: oauth2.Arguments{"skills-api"},
		GrantedAudience:   oauth2.Arguments{"skills-api"},
		Form: url.Values{
			"code_challenge":        {"roundtrip-challenge"},
			"code_challenge_method": {"S256"},
			"redirect_uri":          {"http://127.0.0.1/callback"},
		},
	}
}

func assertSessionExpiry(t *testing.T, row storage.Session, want time.Time) {
	t.Helper()

	if row.ExpiresAt == nil {
		t.Fatalf("%s ExpiresAt = nil, want %s", row.Type, want.Format(time.RFC3339))
	}
	if !row.ExpiresAt.Equal(want) {
		t.Fatalf("%s ExpiresAt = %s, want %s", row.Type, row.ExpiresAt.Format(time.RFC3339), want.Format(time.RFC3339))
	}
}

func assertRequesterRoundtrip(t *testing.T, loaded oauth2.Requester, session *oidcsession.DefaultSession, expected oauth2.Requester) {
	t.Helper()

	if loaded.GetID() != expected.GetID() {
		t.Fatalf("request ID = %q, want %q", loaded.GetID(), expected.GetID())
	}
	if loaded.GetClient().GetID() != expected.GetClient().GetID() {
		t.Fatalf("client ID = %q, want %q", loaded.GetClient().GetID(), expected.GetClient().GetID())
	}
	if !loaded.GetGrantedScopes().Has("skills.read") {
		t.Fatalf("granted scopes = %v, want skills.read", loaded.GetGrantedScopes())
	}
	if loaded.GetRequestForm().Get("code_challenge") != "roundtrip-challenge" {
		t.Fatalf("code_challenge = %q, want roundtrip-challenge", loaded.GetRequestForm().Get("code_challenge"))
	}
	if !loaded.GetRequestedAudience().Has("skills-api") || !loaded.GetGrantedAudience().Has("skills-api") {
		t.Fatalf("audience roundtrip failed: requested=%v granted=%v", loaded.GetRequestedAudience(), loaded.GetGrantedAudience())
	}
	if session.GetSubject() != expected.GetSession().GetSubject() {
		t.Fatalf("subject = %q, want %q", session.GetSubject(), expected.GetSession().GetSubject())
	}
	if session.Username != "roundtrip@example.com" {
		t.Fatalf("username = %q, want roundtrip@example.com", session.Username)
	}
}

type testClient struct {
	id string
}

func (c *testClient) GetID() string                        { return c.id }
func (c *testClient) GetClientSecret() oauth2.ClientSecret { return nil }
func (c *testClient) GetClientSecretPlainText() ([]byte, bool, error) {
	return nil, false, nil
}
func (c *testClient) GetRedirectURIs() []string { return []string{"http://127.0.0.1/callback"} }
func (c *testClient) GetGrantTypes() oauth2.Arguments {
	return oauth2.Arguments{"authorization_code", "refresh_token"}
}
func (c *testClient) GetResponseTypes() oauth2.Arguments { return oauth2.Arguments{"code"} }
func (c *testClient) GetScopes() oauth2.Arguments {
	return oauth2.Arguments{"openid", "skills.read", "skills.write"}
}
func (c *testClient) GetAudience() oauth2.Arguments { return oauth2.Arguments{"skills-api"} }
func (c *testClient) GetResource() oauth2.Arguments { return oauth2.Arguments{"skills-api"} }
func (c *testClient) IsPublic() bool                { return true }

func TestStorageReadsLegacyClaimDates(t *testing.T) {
	const (
		zero      = "0001-01-01T00:00:00Z"
		requested = "2026-07-01T10:00:00.5Z"
	)
	date := time.Date(2026, 7, 1, 11, 0, 0, 0, time.UTC)

	tests := []struct {
		name          string
		claims        map[string]any
		wantErr       bool
		wantExp       time.Time
		wantRequested time.Time
	}{
		{name: "zero dates are unset", claims: map[string]any{"exp": zero, "iat": zero, "auth_time": zero, "rat": zero}},
		{
			name:          "dates keep their value",
			claims:        map[string]any{"exp": "2026-07-01T13:00:00.9+02:00", "rat": requested},
			wantExp:       date,
			wantRequested: date.Add(-time.Hour + 500*time.Millisecond),
		},
		{name: "current numeric dates are untouched", claims: map[string]any{"exp": date.Unix()}, wantExp: date},
		{name: "malformed exp", claims: map[string]any{"exp": "tomorrow"}, wantErr: true},
		{name: "malformed iat", claims: map[string]any{"iat": ""}, wantErr: true},
		{name: "malformed auth_time", claims: map[string]any{"auth_time": true}, wantErr: true},
		{name: "malformed rat", claims: map[string]any{"rat": "yesterday"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			memory := newTestMemoryStore(t)
			if err := memory.SaveSession(t.Context(), storage.Session{
				Type:      storage.SessionTypeAccessToken,
				Signature: "legacy",
				ClientID:  "client-id",
				Active:    true,
				Data:      map[string]any{"session": map[string]any{"id_token_claims": tt.claims}},
			}); err != nil {
				t.Fatalf("SaveSession() error = %v", err)
			}

			var session oidcsession.DefaultSession
			_, err := storage.New(memory).GetAccessTokenSession(t.Context(), "legacy", &session)
			if tt.wantErr {
				if err == nil {
					t.Fatal("malformed session was accepted")
				}
				return
			}
			if err != nil {
				t.Fatalf("GetAccessTokenSession() error = %v", err)
			}
			if tt.wantExp.IsZero() != (session.Claims.ExpirationTime == nil) {
				t.Fatalf("exp = %v, want %v", session.Claims.ExpirationTime, tt.wantExp)
			}
			if !tt.wantExp.IsZero() && !session.Claims.GetExpirationTimeSafe().Equal(tt.wantExp) {
				t.Fatalf("exp = %v, want %v", session.Claims.GetExpirationTimeSafe(), tt.wantExp)
			}
			if !session.RequestedAt.Equal(tt.wantRequested) {
				t.Fatalf("requested_at = %v, want %v", session.RequestedAt, tt.wantRequested)
			}
			if _, leaked := session.Claims.Extra["rat"]; leaked {
				t.Fatal("rat leaked into the extra claims")
			}
		})
	}
}
