package session

import (
	"time"
	"uuid"

	"github.com/antonybholmes/go-users"
	"github.com/antonybholmes/go-web"
	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
)

type (
	BaseSession struct {
		CreatedAt time.Time `json:"created"`
		ExpiresAt time.Time `json:"expires"`
		//CsrfToken string    `json:"csrfToken,omitempty"`
		//IsValid   bool        `json:"valid"`
	}

	SessionData struct {
		BaseSession
		User uuid.UUID `json:"user"`
	}

	SessionInfo struct {
		BaseSession
		User *users.User `json:"user"`
	}
)

const (
	SessionKey = "session"
	//SessionUserKey = "user"

	// SessionCsrfToken = "csrfToken"
	// SessionCreatedAt = "created"
	// SessionExpiresAt = "expires"
)

var (
	ErrInvalidSession = users.NewAccountError("invalid session")
)

// // Get the session info from gin context. This is not the
// // session info stored in the actual session, but rather a
// // cached version of the session info.
func GetSessionInfo(c *gin.Context) (*SessionData, bool) {
	return web.Get[*SessionData](c, SessionKey)
}

// func GetSessionUser(c *gin.Context) (*users.User, bool) {
// 	return web.Get[*users.User](c, SessionUserKey)
// }

func SignOut(c *gin.Context) {
	sess := sessions.Default(c) //.Get(consts.SESSION_NAME, c)

	sess.Clear()
	sess.Options(SessionOptsClear) //.SESSION_OPT_ZERO)
	sess.Save()                    //c.Request(), c.Response())

}
