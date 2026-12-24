package history

import (
	"context"
	"sync"
	"time"
	"uuid"

	"github.com/antonybholmes/go-sys/log"

	"github.com/jellydator/ttlcache/v3"

	"github.com/antonybholmes/go-users/client"
)

type (
	HistoryStore interface {
		Get(ctx context.Context, userID uuid.UUID) ([]*client.ClientInfo, bool)
		Set(ctx context.Context, userID uuid.UUID, clients []*client.ClientInfo)
		Delete(ctx context.Context, userID uuid.UUID)
	}
)

var (
	once     sync.Once
	instance *ttlcache.Cache[uuid.UUID, []*client.ClientInfo]
)

// Instance lazily initializes the cache once, thread-safely
func Init(ttl time.Duration, capacity uint64) *ttlcache.Cache[uuid.UUID, []*client.ClientInfo] {
	once.Do(func() {
		instance = ttlcache.New(
			ttlcache.WithTTL[uuid.UUID, []*client.ClientInfo](ttl),
			ttlcache.WithCapacity[uuid.UUID, []*client.ClientInfo](capacity),
			// Disable touching the TTL on cache hits to ensure items expire based on their original TTL.
			ttlcache.WithDisableTouchOnHit[uuid.UUID, []*client.ClientInfo](),
		)
		go instance.Start()
	})
	// return instance
	return instance
}

func Instance() *ttlcache.Cache[uuid.UUID, []*client.ClientInfo] {
	if instance == nil {
		log.Fatal().Msg("cache instance not initialized")
	}
	return instance
}

// Set adds or updates the given user in the cache with the default TTL.
func Set(ctx context.Context, userID uuid.UUID, clients []*client.ClientInfo) {
	Instance().Set(userID, clients, ttlcache.DefaultTTL)
}

// Get retrieves the user with the given ID from the cache.
// Returns the user and true if found, nil and false otherwise.
func Get(ctx context.Context, userID uuid.UUID) ([]*client.ClientInfo, bool) {
	item := Instance().Get(userID)

	if item == nil {
		return nil, false
	}

	return item.Value(), true
}

func Delete(ctx context.Context, userID uuid.UUID) {
	Instance().Delete(userID)
}
