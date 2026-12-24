package oauth

import (
	"testing"
	"time"
)

// A client never presents a used refresh token again once it has the next one,
// so nothing but a later refresh can remove the answer, which holds live tokens.
func TestRefreshReplayCacheDropsExpiredEntries(t *testing.T) {
	cache := newRefreshReplayCache()
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cache.set("expired", replayedTokenResponse{expiresAt: start.Add(time.Second)}, start)
	cache.set("live", replayedTokenResponse{expiresAt: start.Add(time.Hour)}, start)

	now := start.Add(time.Minute)
	cache.set("new", replayedTokenResponse{expiresAt: now.Add(time.Hour)}, now)

	if _, ok := cache.entries["expired"]; ok {
		t.Error("an expired entry is still held after a later set")
	}
	if len(cache.entries) != 2 {
		t.Errorf("entries = %d, want the live one and the new one", len(cache.entries))
	}
}
