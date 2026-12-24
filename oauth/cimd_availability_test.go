package oauth_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"authelia.com/provider/oauth2"

	"github.com/haakco/mcp-kit/oauth"
	"github.com/haakco/mcp-kit/oauth/storage"
)

const hostedClientID = "https://client.example.test/client.json"

// documentHost is an http.RoundTripper that stands in for the host of a
// metadata document. The zero value serves a valid document.
type documentHost struct {
	mu           sync.Mutex
	hits         int
	open         int
	body         string
	status       int
	err          error
	bodyErr      error
	cacheControl string
	// release, when set, holds every response until it is closed.
	release chan struct{}
}

func (h *documentHost) RoundTrip(request *http.Request) (*http.Response, error) {
	h.mu.Lock()
	h.hits++
	h.open++
	defer h.change(func(h *documentHost) { h.open-- })
	body, status, err, bodyErr := h.body, h.status, h.err, h.bodyErr
	cacheControl, release := h.cacheControl, h.release
	h.mu.Unlock()

	if release != nil {
		select {
		case <-release:
		case <-request.Context().Done():
			return nil, request.Context().Err()
		}
	}
	if err != nil {
		return nil, err
	}
	if body == "" {
		body = fmt.Sprintf(
			`{"client_id":%q,"client_name":"Hosted","redirect_uris":["http://127.0.0.1:8765/callback"]}`, request.URL)
	}
	if status == 0 {
		status = http.StatusOK
	}
	reader := io.Reader(strings.NewReader(body))
	if bodyErr != nil {
		reader = io.MultiReader(strings.NewReader(body[:10]), failingReader{bodyErr})
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Cache-Control": {cacheControl}},
		Body:       io.NopCloser(reader),
		Request:    request,
	}, nil
}

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

func (h *documentHost) change(apply func(*documentHost)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	apply(h)
}

func (h *documentHost) hitCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hits
}

func (h *documentHost) openCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.open
}

func newHostedFetcher(t *testing.T, host *documentHost) *oauth.ClientIDMetadataFetcher {
	t.Helper()
	return newTestFetcher(t, oauth.ClientIDMetadataConfig{HTTPClient: &http.Client{Transport: host}}, nil)
}

func mustResolve(t *testing.T, fetcher *oauth.ClientIDMetadataFetcher, clientID string) {
	t.Helper()
	if _, err := fetcher.ResolveClient(t.Context(), clientID); err != nil {
		t.Fatalf("ResolveClient(%s): %v", clientID, err)
	}
}

func TestClientIDMetadataFreshnessIsBounded(t *testing.T) {
	for _, tt := range []struct {
		cacheControl string
		fresh, stale time.Duration
	}{
		{"no-store,no-cache,max-age=0", 4 * time.Minute, 6 * time.Minute},
		{"max-age=0", 4 * time.Minute, 6 * time.Minute},
		{"max-age=3600", 59 * time.Minute, 61 * time.Minute},
		{"max-age=31536000", 23 * time.Hour, 25 * time.Hour},
	} {
		t.Run(tt.cacheControl, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				host := &documentHost{cacheControl: tt.cacheControl}
				fetcher := newHostedFetcher(t, host)
				mustResolve(t, fetcher, hostedClientID)

				time.Sleep(tt.fresh)
				mustResolve(t, fetcher, hostedClientID)
				if hits := host.hitCount(); hits != 1 {
					t.Fatalf("fetches after %s = %d, want 1", tt.fresh, hits)
				}
				time.Sleep(tt.stale - tt.fresh)
				mustResolve(t, fetcher, hostedClientID)
				if hits := host.hitCount(); hits != 2 {
					t.Fatalf("fetches after %s = %d, want 2", tt.stale, hits)
				}
			})
		})
	}
}

func TestClientIDMetadataReusesLastGoodCopyDuringOutage(t *testing.T) {
	outages := map[string]func(*documentHost){
		"network error":     func(h *documentHost) { h.err = errors.New("connection refused") },
		"interrupted body":  func(h *documentHost) { h.bodyErr = io.ErrUnexpectedEOF },
		"forbidden":         func(h *documentHost) { h.status = http.StatusForbidden },
		"too many requests": func(h *documentHost) { h.status = http.StatusTooManyRequests },
		"server error":      func(h *documentHost) { h.status = http.StatusInternalServerError },
		"unavailable":       func(h *documentHost) { h.status = http.StatusServiceUnavailable },
	}
	for name, breakHost := range outages {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				host := &documentHost{}
				fetcher := newHostedFetcher(t, host)
				mustResolve(t, fetcher, hostedClientID)

				host.change(breakHost)
				time.Sleep(6 * time.Minute)
				for range 10 {
					mustResolve(t, fetcher, hostedClientID)
				}
				if hits := host.hitCount(); hits != 2 {
					t.Fatalf("fetches = %d, want 2: one retry, then a pause", hits)
				}
				time.Sleep(2 * time.Minute)
				mustResolve(t, fetcher, hostedClientID)
				if hits := host.hitCount(); hits != 3 {
					t.Fatalf("fetches = %d, want 3 after the pause", hits)
				}

				time.Sleep(23 * time.Hour)
				mustResolve(t, fetcher, hostedClientID)
				time.Sleep(time.Hour)
				if _, err := fetcher.ResolveClient(t.Context(), hostedClientID); err == nil {
					t.Fatal("the copy was reused more than 24 hours after its last successful fetch")
				}
			})
		})
	}
}

func TestClientIDMetadataPauseDoesNotExtendReuse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := &documentHost{}
		fetcher := newHostedFetcher(t, host)
		mustResolve(t, fetcher, hostedClientID)
		host.change(func(h *documentHost) { h.status = http.StatusForbidden })

		time.Sleep(24*time.Hour - time.Second)
		mustResolve(t, fetcher, hostedClientID)
		time.Sleep(2 * time.Second)
		if _, err := fetcher.ResolveClient(t.Context(), hostedClientID); err == nil {
			t.Fatal("the retry pause carried the copy past 24 hours")
		}
	})
}

func TestClientIDMetadataDropsCopyWhenDocumentIsWithdrawn(t *testing.T) {
	withdrawals := map[string]func(*documentHost){
		"not found": func(h *documentHost) { h.status = http.StatusNotFound },
		"gone":      func(h *documentHost) { h.status = http.StatusGone },
		"redirect":  func(h *documentHost) { h.status = http.StatusFound },
		"not JSON":  func(h *documentHost) { h.body = "<html>" },
		"no longer valid": func(h *documentHost) {
			h.body = fmt.Sprintf(`{"client_id":%q,"client_name":"Hosted"}`, hostedClientID)
		},
	}
	for name, withdraw := range withdrawals {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				host := &documentHost{}
				fetcher := newHostedFetcher(t, host)
				mustResolve(t, fetcher, hostedClientID)

				host.change(withdraw)
				time.Sleep(6 * time.Minute)
				if _, err := fetcher.ResolveClient(t.Context(), hostedClientID); err == nil {
					t.Fatal("a withdrawn document still resolved")
				}
				host.change(func(h *documentHost) { h.status = http.StatusServiceUnavailable })
				if _, err := fetcher.ResolveClient(t.Context(), hostedClientID); err == nil {
					t.Fatal("a later outage brought the withdrawn copy back")
				}
			})
		})
	}
}

func TestClientIDMetadataSharesConcurrentFetches(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := &documentHost{release: make(chan struct{})}
		fetcher := newHostedFetcher(t, host)

		// The first caller starts the fetch and leaves. The others must still
		// get its result.
		firstContext, leave := context.WithCancel(t.Context())
		first := make(chan error, 1)
		go func() {
			_, err := fetcher.ResolveClient(firstContext, hostedClientID)
			first <- err
		}()
		synctest.Wait()

		const callers = 20
		results := make(chan error, callers)
		for range callers {
			go func() {
				_, err := fetcher.ResolveClient(t.Context(), hostedClientID)
				results <- err
			}()
		}
		synctest.Wait()
		leave()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled caller error = %v, want context.Canceled", err)
		}
		close(host.release)
		for range callers {
			if err := <-results; err != nil {
				t.Fatalf("ResolveClient: %v", err)
			}
		}
		if hits := host.hitCount(); hits != 1 {
			t.Fatalf("fetches = %d, want 1", hits)
		}
	})
}

func TestClientIDMetadataBoundsHungFetchWithCustomClient(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := &documentHost{release: make(chan struct{})}
		fetcher := newHostedFetcher(t, host)
		started := time.Now()
		if _, err := fetcher.ResolveClient(t.Context(), hostedClientID); err == nil {
			t.Fatal("ResolveClient succeeded without a response")
		}
		if waited := time.Since(started); waited > 10*time.Second {
			t.Fatalf("waited %s for a hung host", waited)
		}
	})
}

// Anyone can start a fetch without signing in, so one that nobody waits for must
// not keep its connection.
func TestClientIDMetadataEndsFetchWhenLastCallerLeaves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := &documentHost{release: make(chan struct{})}
		fetcher := newHostedFetcher(t, host)

		ctx, leave := context.WithCancel(t.Context())
		results := make(chan error, 2)
		for range 2 {
			go func() {
				_, err := fetcher.ResolveClient(ctx, hostedClientID)
				results <- err
			}()
		}
		synctest.Wait()
		if open := host.openCount(); open != 1 {
			t.Fatalf("open fetches = %d, want 1", open)
		}
		leave()
		synctest.Wait()
		if open := host.openCount(); open != 0 {
			t.Fatalf("open fetches after every caller left = %d, want 0", open)
		}
		for range 2 {
			if err := <-results; !errors.Is(err, context.Canceled) {
				t.Fatalf("error = %v, want context.Canceled", err)
			}
		}

		host.change(func(h *documentHost) { h.release = nil })
		mustResolve(t, fetcher, hostedClientID)
	})
}

// An abandoned fetch says nothing about the host. Counting it as an outage would
// let anyone keep a withdrawn document in use.
func TestClientIDMetadataAbandonedFetchIsNotAnOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := &documentHost{}
		fetcher := newHostedFetcher(t, host)
		mustResolve(t, fetcher, hostedClientID)
		time.Sleep(6 * time.Minute)

		host.change(func(h *documentHost) { h.release = make(chan struct{}) })
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		if _, err := fetcher.ResolveClient(ctx, hostedClientID); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("error = %v, want context.DeadlineExceeded", err)
		}
		synctest.Wait()

		host.change(func(h *documentHost) { h.release, h.status = nil, http.StatusNotFound })
		if _, err := fetcher.ResolveClient(t.Context(), hostedClientID); err == nil {
			t.Fatal("the withdrawn document still resolved after an abandoned fetch")
		}
	})
}

func TestClientIDMetadataHungHostDoesNotOutlastCallerDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := &documentHost{}
		fetcher := newHostedFetcher(t, host)
		mustResolve(t, fetcher, hostedClientID)
		host.change(func(h *documentHost) { h.release = make(chan struct{}) })
		time.Sleep(6 * time.Minute)

		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		if _, err := fetcher.ResolveClient(ctx, hostedClientID); err != nil {
			t.Fatalf("ResolveClient with a last good copy and a hung host: %v", err)
		}
	})
}

func TestClientIDMetadataFirstFetchMayBeSlow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := &documentHost{release: make(chan struct{})}
		fetcher := newHostedFetcher(t, host)
		time.AfterFunc(4*time.Second, func() { close(host.release) })
		mustResolve(t, fetcher, hostedClientID)
	})
}

func TestClientIDMetadataKeepsCopyEvictedDuringHungFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := &documentHost{}
		fetcher := newHostedFetcher(t, host)
		mustResolve(t, fetcher, hostedClientID)
		time.Sleep(6 * time.Minute)

		host.change(func(h *documentHost) { h.release = make(chan struct{}) })
		result := make(chan error, 1)
		go func() {
			_, err := fetcher.ResolveClient(t.Context(), hostedClientID)
			result <- err
		}()
		synctest.Wait()

		host.change(func(h *documentHost) { h.release = nil })
		for i := range 300 {
			time.Sleep(time.Millisecond)
			mustResolve(t, fetcher, fmt.Sprintf("https://filler.example.test/%d.json", i))
		}
		if err := <-result; err != nil {
			t.Fatalf("the copy evicted during the fetch was not reused: %v", err)
		}
		hits := host.hitCount()
		mustResolve(t, fetcher, hostedClientID)
		if host.hitCount() != hits {
			t.Fatal("the reused copy was not put back in the cache")
		}
	})
}

// Anyone can add documents to the cache, so filling it must not remove the copy
// of a client in use.
func TestClientIDMetadataCacheEvictsLeastRecentlyUsed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := &documentHost{cacheControl: "max-age=86400"}
		fetcher := newHostedFetcher(t, host)
		filler := func(i int) string { return fmt.Sprintf("https://filler.example.test/%d.json", i) }

		mustResolve(t, fetcher, hostedClientID)
		const fillers = 1000
		for i := range fillers {
			time.Sleep(time.Millisecond)
			mustResolve(t, fetcher, filler(i))
			time.Sleep(time.Millisecond)
			mustResolve(t, fetcher, hostedClientID)
		}
		if hits := host.hitCount(); hits != fillers+1 {
			t.Fatalf("fetches = %d, want %d: the client in use was evicted", hits, fillers+1)
		}
		mustResolve(t, fetcher, filler(0))
		if hits := host.hitCount(); hits != fillers+2 {
			t.Fatal("the oldest filler is still cached, so the cache is not bounded")
		}
	})
}

func TestProviderSharesItsClientMetadataResolver(t *testing.T) {
	host := &documentHost{}
	provider := newTestProviderWithConfig(t, storage.NewMemoryStore(), oauth.Config{
		ClientIDMetadata: oauth.ClientIDMetadataConfig{HTTPClient: &http.Client{Transport: host}},
	})
	server := newOAuthTestServer(provider)
	defer server.Close()

	response, err := noRedirectClient().Get(metadataAuthorizeURL(server.URL, hostedClientID))
	if err != nil {
		t.Fatalf("GET authorize: %v", err)
	}
	_ = response.Body.Close()

	client, err := provider.ClientMetadataResolver().ResolveClient(t.Context(), hostedClientID)
	if err != nil {
		t.Fatalf("ResolveClient: %v", err)
	}
	if client.ID != hostedClientID {
		t.Fatalf("client = %q, want %q", client.ID, hostedClientID)
	}
	if hits := host.hitCount(); hits != 1 {
		t.Fatalf("fetches = %d, want 1 shared by the sign-in and the resolver", hits)
	}
}

func TestProviderHasNoClientMetadataResolverWhenDisabled(t *testing.T) {
	provider := newTestProviderWithConfig(t, storage.NewMemoryStore(), oauth.Config{
		ClientIDMetadata: oauth.ClientIDMetadataConfig{Disabled: true},
	})
	if resolver := provider.ClientMetadataResolver(); resolver != nil {
		t.Fatalf("resolver = %v, want nil", resolver)
	}
}

// TestIssuedTokenSurvivesDocumentOutage signs in with a metadata client, then
// introspects its token while the document's host answers 403.
func TestIssuedTokenSurvivesDocumentOutage(t *testing.T) {
	metadata := newMetadataServer(t)
	metadata.header = map[string]string{"Cache-Control": "no-store"}
	var clock struct {
		sync.Mutex
		offset time.Duration
	}
	provider := newTestProviderWithConfig(t, storage.NewMemoryStore(), oauth.Config{
		ClientIDMetadata: oauth.ClientIDMetadataConfig{AllowLoopback: true},
		Now: func() time.Time {
			clock.Lock()
			defer clock.Unlock()
			return time.Now().Add(clock.offset)
		},
	})
	server := newOAuthTestServer(provider)
	defer server.Close()

	response, err := noRedirectClient().Get(metadataAuthorizeURL(server.URL, metadata.clientID()))
	if err != nil {
		t.Fatalf("GET authorize: %v", err)
	}
	_ = response.Body.Close()
	callback, err := response.Location()
	if err != nil {
		t.Fatalf("authorize returned %d without a redirect: %v", response.StatusCode, err)
	}
	exchange, err := http.PostForm(server.URL+"/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {metadata.clientID()},
		"code":          {callback.Query().Get("code")},
		"redirect_uri":  {"http://127.0.0.1:8765/callback"},
		"code_verifier": {metadataCodeVerifier},
	})
	if err != nil {
		t.Fatalf("POST token: %v", err)
	}
	defer func() { _ = exchange.Body.Close() }()
	accessToken := decodeTokenField(t, exchange, "access_token")

	metadata.status = http.StatusForbidden
	clock.Lock()
	clock.offset = 10 * time.Minute
	clock.Unlock()
	hitsBefore := metadata.hits.Load()

	_, requester, err := provider.OAuth2Provider().IntrospectToken(
		t.Context(), accessToken, oauth2.AccessToken, oauth.NewEmptySession())
	if err != nil {
		t.Fatalf("introspect during the outage: %v", err)
	}
	if got := requester.GetClient().GetID(); got != metadata.clientID() {
		t.Fatalf("client = %q, want %q", got, metadata.clientID())
	}
	if metadata.hits.Load() == hitsBefore {
		t.Fatal("the document was not fetched again, so the outage was not exercised")
	}
}
