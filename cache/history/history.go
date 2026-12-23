package history

import (
	"context"
	"sync"
	"time"
	"uuid"

	"github.com/jellydator/ttlcache/v3"

	"github.com/antonybholmes/go-users/client"
)

type (
	HistoryStore interface {
		Get(ctx context.Context, userID uuid.UUID) ([]*client.ClientInfo, bool, error)
		Set(ctx context.Context, userID uuid.UUID, clients []*client.ClientInfo) error
		Delete(ctx context.Context, userID uuid.UUID) error
	}
)

const (
	CacheTTL      = 5 * time.Minute
	CacheCapacity = 1000
)

var (
	once     sync.Once
	instance *ttlcache.Cache[uuid.UUID, []*client.ClientInfo]
)

// Instance lazily initializes the cache once, thread-safely
func Instance() *ttlcache.Cache[uuid.UUID, []*client.ClientInfo] {
	once.Do(func() {
		instance = ttlcache.New(
			ttlcache.WithTTL[uuid.UUID, []*client.ClientInfo](CacheTTL),
			ttlcache.WithCapacity[uuid.UUID, []*client.ClientInfo](CacheCapacity),
			//ttlcache.WithDisableTouchOnHit[uuid.UUID, []*client.ClientInfo](),
		)
		go instance.Start()
	})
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
