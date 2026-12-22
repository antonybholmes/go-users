package history

import (
	"sync"
	"time"
	"uuid"

	"github.com/jellydator/ttlcache/v3"

	"github.com/antonybholmes/go-users/client"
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
		)
		go instance.Start()
	})
	return instance
}

// CheckHistory returns true if the user with the given ID exists in the cache,
// false otherwise.
func CheckHistory(userID uuid.UUID) bool {
	item := Instance().Get(userID)
	return item != nil
}

// SetHistory adds or updates the given user in the cache with the default TTL.
func SetHistory(userID uuid.UUID, clients []*client.ClientInfo) {
	Instance().Set(userID, clients, ttlcache.DefaultTTL)
}

// GetHistory retrieves the user with the given ID from the cache.
// Returns the user and true if found, nil and false otherwise.
func GetHistory(userID uuid.UUID) ([]*client.ClientInfo, bool) {
	item := Instance().Get(userID)

	if item == nil {
		return nil, false
	}

	return item.Value(), true
}

func DeleteHistory(userID uuid.UUID) {
	Instance().Delete(userID)
}
