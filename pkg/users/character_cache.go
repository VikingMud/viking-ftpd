package users

import (
	"sync"
	"time"
)

// Character contains only the metadata used for authorization.
type Character struct {
	Level int
}

type cacheEntry struct {
	character Character
	expiresAt time.Time
}

// CharacterCache shares metadata across sessions. Authentication reads
// directly from the underlying Source and invalidates after a successful login.
type CharacterCache struct {
	source Source
	ttl    time.Duration

	mu          sync.Mutex
	entries     map[string]cacheEntry
	nextCleanup time.Time
}

// NewCharacterCache creates a cache. A zero TTL bypasses caching.
func NewCharacterCache(source Source, ttl time.Duration) *CharacterCache {
	return &CharacterCache{source: source, ttl: ttl, entries: make(map[string]cacheEntry)}
}

// Character returns a snapshot. Hits never extend its lifetime.
func (c *CharacterCache) Character(username string) (Character, error) {
	if c.ttl <= 0 {
		return c.load(username)
	}

	// Serialize local file loads with invalidation so a slow refresh cannot
	// restore a stale entry after a successful login.
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	if entry, ok := c.entries[username]; ok && now.Before(entry.expiresAt) {
		return entry.character, nil
	}
	delete(c.entries, username)

	if !now.Before(c.nextCleanup) {
		for name, entry := range c.entries {
			if !now.Before(entry.expiresAt) {
				delete(c.entries, name)
			}
		}
		c.nextCleanup = now.Add(5 * time.Minute)
	}

	character, err := c.load(username)
	if err == nil {
		c.entries[username] = cacheEntry{character: character, expiresAt: now.Add(c.ttl)}
	}
	return character, err
}

func (c *CharacterCache) load(username string) (Character, error) {
	user, err := c.source.LoadUser(username)
	if err != nil {
		return Character{}, err
	}
	return Character{Level: user.Level}, nil
}

// Invalidate forces a fresh read on the next authorization check.
func (c *CharacterCache) Invalidate(username string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, username)
}
