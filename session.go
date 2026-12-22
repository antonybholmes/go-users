package users

import (
	"encoding/json"
	"errors"
	"time"

	sysdb "github.com/antonybholmes/go-sys/db"
	"github.com/antonybholmes/go-web"
	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
)

type (
	SessionInfo struct {
		sysdb.UUIDEntity
		User      *User     `json:"user"`
		ExpiresAt time.Time `json:"expires"`
		CsrfToken string    `json:"csrfToken,omitempty"`
		//IsValid   bool        `json:"valid"`
	}
)

const (
	SessionKey     = "session"
	SessionUserKey = "user"

	SessionCsrfToken = "csrfToken"
	SessionCreatedAt = "created"
	SessionExpiresAt = "expires"
)

// Get the session info from gin context. This is not the
// session info stored in the actual session, but rather a
// cached version of the session info.
func GetSessionInfo(c *gin.Context) (*SessionInfo, bool) {
	return web.Get[*SessionInfo](c, SessionKey)
}

func GetSessionUser(c *gin.Context) (*User, bool) {
	return web.Get[*User](c, SessionUserKey)
}

// Read the actual session info from the session store.
func ReadSessionInfo(c *gin.Context) (*SessionInfo, error) {
	session := sessions.Default(c)

	userData := session.Get(SessionUserKey)

	if userData == nil {
		return nil, errors.New("session user data is nil")
	}

	var user User

	if err := json.Unmarshal([]byte(userData.(string)), &user); err != nil {
		return nil, err
	}

	createdAt, _ := session.Get(SessionCreatedAt).(string)
	expiresAt, _ := session.Get(SessionExpiresAt).(string)
	csrfToken, _ := session.Get(SessionCsrfToken).(string)

	created, err := time.Parse(time.RFC3339, createdAt)
	if err != nil {
		return nil, err
	}

	expires, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		return nil, err
	}

	return &SessionInfo{User: &user,
			CreatedAt: created,
			ExpiresAt: expires,
			CsrfToken: csrfToken},
		nil
}
