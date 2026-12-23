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
		Get(ctx context.Context, userID uuid.UUID) (*users.User, bool, error)
		Set(ctx context.Context, userID uuid.UUID, user *users.User) error
		Delete(ctx context.Context, userID uuid.UUID) error
	}
)

const (
	CacheTTL      = 5 * time.Minute
	CacheCapacity = 1000
)

var (
	once     sync.Once
	instance *ttlcache.Cache[uuid.UUID, *users.User]
)

// Instance lazily initializes the cache once, thread-safely
func Instance() *ttlcache.Cache[uuid.UUID, *users.User] {
	once.Do(func() {
		instance = ttlcache.New(
			ttlcache.WithTTL[uuid.UUID, *users.User](CacheTTL),
			ttlcache.WithCapacity[uuid.UUID, *users.User](CacheCapacity),
		)
		go instance.Start()
	})
	return instance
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
