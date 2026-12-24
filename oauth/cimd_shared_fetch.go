package oauth

import (
	"context"
	"sync"

	"github.com/haakco/mcp-kit/oauth/storage"
)

// sharedMetadataFetches lets simultaneous lookups of one document share a fetch.
// A fetch survives any caller that leaves, but ends with the last one:
// unauthenticated callers can start fetches, so an abandoned one must not keep
// its connection.
type sharedMetadataFetches struct {
	mu      sync.Mutex
	running map[string]*sharedMetadataFetch
}

type sharedMetadataFetch struct {
	cancel  context.CancelFunc
	waiting int

	// client and err are set before done is closed.
	done   chan struct{}
	client storage.Client
	err    error
}

type metadataFetchFunc func(ctx context.Context, clientID string) (storage.Client, error)

func newSharedMetadataFetches() *sharedMetadataFetches {
	return &sharedMetadataFetches{running: map[string]*sharedMetadataFetch{}}
}

func (s *sharedMetadataFetches) do(ctx context.Context, clientID string, fetch metadataFetchFunc) (storage.Client, error) {
	shared := s.join(ctx, clientID, fetch)
	defer s.leave(clientID, shared)

	select {
	case <-ctx.Done():
		return storage.Client{}, ctx.Err()
	case <-shared.done:
		return shared.client, shared.err
	}
}

func (s *sharedMetadataFetches) join(ctx context.Context, clientID string, fetch metadataFetchFunc) *sharedMetadataFetch {
	s.mu.Lock()
	defer s.mu.Unlock()

	if shared, ok := s.running[clientID]; ok {
		shared.waiting++
		return shared
	}
	fetchContext, cancel := context.WithCancel(context.WithoutCancel(ctx))
	shared := &sharedMetadataFetch{cancel: cancel, waiting: 1, done: make(chan struct{})}
	s.running[clientID] = shared
	go func() {
		shared.client, shared.err = fetch(fetchContext, clientID)
		s.forget(clientID, shared)
		close(shared.done)
	}()
	return shared
}

func (s *sharedMetadataFetches) leave(clientID string, shared *sharedMetadataFetch) {
	s.mu.Lock()
	defer s.mu.Unlock()

	shared.waiting--
	if shared.waiting == 0 {
		shared.cancel()
		s.forgetLocked(clientID, shared)
	}
}

func (s *sharedMetadataFetches) forget(clientID string, shared *sharedMetadataFetch) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forgetLocked(clientID, shared)
}

// forgetLocked leaves a newer fetch of the same document in place.
func (s *sharedMetadataFetches) forgetLocked(clientID string, shared *sharedMetadataFetch) {
	if s.running[clientID] == shared {
		delete(s.running, clientID)
	}
}
