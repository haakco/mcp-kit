package oauth

import (
	"sync"
	"time"

	"github.com/haakco/mcp-kit/oauth/storage"
)

const (
	// clientMetadataMinLifetime applies even to no-store. Clients are resolved
	// on every token introspection, so a shorter lifetime would send the
	// client's host a request for each API call.
	clientMetadataMinLifetime = 5 * time.Minute
	// clientMetadataMaxReuse limits how long a copy is used after its last
	// successful fetch, during an outage or under a long max-age.
	clientMetadataMaxReuse = 24 * time.Hour
	// clientMetadataRetryPause spaces out fetches from a host that is failing.
	clientMetadataRetryPause    = time.Minute
	clientMetadataMaxCacheItems = 256
)

// clientMetadataCache holds the last good copy of each document. Expired copies
// stay, because an outage may still need them.
//
// Unauthenticated callers choose the client IDs, so the size is bounded and the
// least recently used copy goes first. Failures are not stored: they would let
// a caller push out good copies without hosting any document.
type clientMetadataCache struct {
	now func() time.Time

	mu      sync.Mutex
	entries map[string]cachedMetadataDocument
}

type cachedMetadataDocument struct {
	client    storage.Client
	fetchedAt time.Time
	refetchAt time.Time
	usedAt    time.Time
}

func (d cachedMetadataDocument) reuseUntil() time.Time {
	return d.fetchedAt.Add(clientMetadataMaxReuse)
}

func newClientMetadataCache(now func() time.Time) *clientMetadataCache {
	return &clientMetadataCache{now: now, entries: map[string]cachedMetadataDocument{}}
}

// fresh returns the copy for clientID unless it is due to be fetched again.
func (c *clientMetadataCache) fresh(clientID string) (storage.Client, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now()
	entry, ok := c.entries[clientID]
	if !ok {
		return storage.Client{}, false
	}
	entry.usedAt = now
	c.entries[clientID] = entry
	return entry.client, entry.refetchAt.After(now)
}

// lastGood returns the copy to fall back to if the next fetch fails. It drops
// one that is too old.
func (c *clientMetadataCache) lastGood(clientID string) (cachedMetadataDocument, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	entry, ok := c.entries[clientID]
	if !ok {
		return cachedMetadataDocument{}, false
	}
	if !entry.reuseUntil().After(c.now()) {
		delete(c.entries, clientID)
		return cachedMetadataDocument{}, false
	}
	return entry, true
}

// reuse keeps entry after a failed fetch and delays the next attempt.
func (c *clientMetadataCache) reuse(clientID string, entry cachedMetadataDocument) {
	now := c.now()
	entry.usedAt = now
	entry.refetchAt = now.Add(clientMetadataRetryPause)
	if entry.refetchAt.After(entry.reuseUntil()) {
		entry.refetchAt = entry.reuseUntil()
	}
	c.put(clientID, entry)
}

func (c *clientMetadataCache) store(clientID string, client storage.Client, lifetime time.Duration) {
	now := c.now()
	c.put(clientID, cachedMetadataDocument{
		client:    client,
		fetchedAt: now,
		refetchAt: now.Add(min(lifetime, clientMetadataMaxReuse)),
		usedAt:    now,
	})
}

func (c *clientMetadataCache) put(clientID string, entry cachedMetadataDocument) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, exists := c.entries[clientID]; !exists && len(c.entries) >= clientMetadataMaxCacheItems {
		c.evictLeastRecentlyUsedLocked()
	}
	c.entries[clientID] = entry
}

func (c *clientMetadataCache) remove(clientID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, clientID)
}

func (c *clientMetadataCache) evictLeastRecentlyUsedLocked() {
	var oldest string
	var oldestUse time.Time
	for clientID, entry := range c.entries {
		if oldest == "" || entry.usedAt.Before(oldestUse) {
			oldest, oldestUse = clientID, entry.usedAt
		}
	}
	delete(c.entries, oldest)
}
