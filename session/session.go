package session

import (
	"errors"
	"time"
	"uuid"

	"github.com/antonybholmes/go-users"
	"github.com/antonybholmes/go-web"
	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
)

type (
	SessionInfo struct {
		//UserID uuid.UUID `json:"userId"`
		//sysdb.UUIDEntity
		User      *users.User `json:"user"`
		CreatedAt time.Time   `json:"created"`
		ExpiresAt time.Time   `json:"expires"`
		//CsrfToken string    `json:"csrfToken,omitempty"`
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

var (
	ErrInvalidSession = users.NewAccountError("invalid session")
)

func (s *SessionInfo) Copy() *SessionInfo {
	c := *s
	//c.User = s.User.Copy()
	return &c
}

// // Get the session info from gin context. This is not the
// // session info stored in the actual session, but rather a
// // cached version of the session info.
func GetSessionInfo(c *gin.Context) (*SessionInfo, bool) {
	return web.Get[*SessionInfo](c, SessionKey)
}

func GetSessionUser(c *gin.Context) (*users.User, bool) {
	return web.Get[*users.User](c, SessionUserKey)
}

// Read the actual session info from the session store.
func ReadSessionInfo(c *gin.Context) (*SessionInfo, error) {
	session := sessions.Default(c)

	user, _ := session.Get(SessionUserKey).(string)
	createdAt, _ := session.Get(SessionCreatedAt).(string)
	expiresAt, _ := session.Get(SessionExpiresAt).(string)
	//csrfToken, _ := session.Get(SessionCsrfToken).(string)

	userID, err := uuid.Parse(user)
	if err != nil {
		return nil, errors.New("invalid user ID")
	}

	created, err := time.Parse(time.RFC3339, createdAt)
	if err != nil {
		return nil, err
	}

	expires, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		return nil, err
	}

	return &SessionInfo{
		User: &users.User{ID: userID},
		//User:      &user,
		CreatedAt: created,
		ExpiresAt: expires,
		//CsrfToken: csrfToken,
	}, nil
}
