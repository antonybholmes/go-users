package user

import (
	"context"

	"sync"
	"time"
	"uuid"

	"github.com/antonybholmes/go-users"
	userdb "github.com/antonybholmes/go-users/db"
	"github.com/jellydator/ttlcache/v3"
)

type (
	UserStore interface {
		Get(ctx context.Context, userID uuid.UUID) (*users.User, error)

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

func Stop() {
	instance.Stop()
}

// Get retrieves the user with the given ID from the cache.
// Returns the user and true if found, nil and false otherwise.
func Get(ctx context.Context, userID uuid.UUID) (*users.User, error) {
	item := instance.Get(userID)

	if item != nil {
		return item.Value(), nil
	}

	// cache miss, fetch from the database
	user, err := userdb.FindUserByID(ctx, userID, false)
	if err != nil {
		return nil, err
	}

	instance.Set(user.ID, user, ttlcache.DefaultTTL)

	return user, nil
}

func Delete(ctx context.Context, userID uuid.UUID) {
	instance.Delete(userID)
}
