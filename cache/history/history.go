package history

import (
	"context"
	"fmt"
	"sync"
	"time"
	"uuid"

	"github.com/jellydator/ttlcache/v3"

	"github.com/antonybholmes/go-users/client"

	sysdb "github.com/antonybholmes/go-sys/db"
	userdb "github.com/antonybholmes/go-users/db"
)

type (
	HistoryStore interface {
		Get(ctx context.Context, userID uuid.UUID, loginHistory int) ([]*client.ClientInfo, error)

		Delete(ctx context.Context, userID uuid.UUID, loginHistory int)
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

// Get retrieves the user with the given ID from the cache.
// Returns the user and true if found, nil and false otherwise.
func Get(ctx context.Context, userID uuid.UUID, loginHistory int) ([]*client.ClientInfo, error) {
	if loginHistory <= 0 {
		return nil, fmt.Errorf("invalid loginHistory: %d", loginHistory)
	}

	item := instance.Get(userID)
	var logins []*client.ClientInfo

	if item == nil {
		// If not found in cache, fetch a list from the db of fixed length and store it in the cache
		logins, err := userdb.LoginHistory(ctx, userID, sysdb.MaxPageSize, false)
		if err != nil {
			return nil, err
		}

		// Cache the login history for future requests
		instance.Set(userID, logins, ttlcache.DefaultTTL)
	} else {
		logins = item.Value()
	}

	// Limit the number of login history entries to the requested amount
	logins = logins[:min(loginHistory, len(logins))]

	return logins, nil
}

// Delete removes the cached login history for the given user and loginHistory.
// If loginHistory is greater than 0, only that specific entry is deleted.
// If loginHistory is 0 or less, all entries for the user are deleted.
func Delete(ctx context.Context, userID uuid.UUID) {
	// find all keys for this user and delete them
	instance.Delete(userID)
}
