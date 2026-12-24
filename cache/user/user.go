package user

import (
	"context"
	"sync"
	"time"
	"uuid"

	"github.com/jellydator/ttlcache/v3"

	"github.com/antonybholmes/go-users"
)

type (
	UserStore interface {
		Get(ctx context.Context, userID uuid.UUID) (*users.User, bool)
		Set(ctx context.Context, user *users.User)
		Delete(ctx context.Context, userID uuid.UUID)
	}
)

const (
	CacheTTL      = 2 * time.Minute
	CacheCapacity = 1000
)

var (
	once     sync.Once
	instance *ttlcache.Cache[uuid.UUID, *users.User]
)

func Init(ttl time.Duration, capacity uint64) {
	once.Do(func() {
		instance = ttlcache.New(
			ttlcache.WithTTL[uuid.UUID, *users.User](ttl),
			ttlcache.WithCapacity[uuid.UUID, *users.User](capacity),
			// Disable touching the TTL on cache hits to ensure items expire based on their original TTL.
			ttlcache.WithDisableTouchOnHit[uuid.UUID, *users.User](),
		)
		go instance.Start()
	})

}

// Instance lazily initializes the cache once, thread-safely
func Instance() *ttlcache.Cache[uuid.UUID, *users.User] {
	if instance == nil {
		// Fallback to sensible defaults so tests or forgotten Init() calls don't crash
		Init(CacheTTL, CacheCapacity)
	}
	return instance
}

func Stop() {
	Instance().Stop()
}

// Set adds or updates the given user in the cache with the default TTL.
func Set(ctx context.Context, user *users.User) {
	Instance().Set(user.ID, user, ttlcache.DefaultTTL)

}

// Get retrieves the user with the given ID from the cache.
// Returns the user and true if found, nil and false otherwise.
func Get(ctx context.Context, userID uuid.UUID) (*users.User, bool) {
	item := Instance().Get(userID)

	if item == nil {
		return nil, false
	}

	return item.Value(), true
}

func DeleteUser(ctx context.Context, userID uuid.UUID) {
	Instance().Delete(userID)

}
