package middleware

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/antonybholmes/go-users"
	"github.com/antonybholmes/go-web"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
)

type SessionInfo struct {
	AuthUser  *users.User `json:"user"`
	CreatedAt string      `json:"createdAt"`
	ExpiresAt string      `json:"expiresAt"`
	CsrfToken string      `json:"csrfToken,omitempty"`
	IsValid   bool        `json:"valid"`
}

var (
	SessionOptsZero = sessions.Options{
		Path:     "/",
		MaxAge:   0,
		HttpOnly: true, //false,
		Secure:   true,
		SameSite: http.SameSiteNoneMode,
	}

	SessionOptsClear = sessions.Options{
		Path:     "/",
		MaxAge:   -1,   // -1 to delete the cookie
		HttpOnly: true, //false,
		Secure:   true,
		SameSite: http.SameSiteNoneMode,
	}
)

// basic check that session exists and seems to be populated with the user
func SessionIsValidMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		session := sessions.Default(c)

		sessData, err := ReadSessionInfo(c, session)

		if err != nil {
			web.UnauthorizedResp(c, users.ErrInvalidSession)
			return
		}

		// Set user to the session data in the context
		c.Set("user", sessData.AuthUser)

		c.Next()
	}
}

func ReadSessionInfo(c *gin.Context, session sessions.Session) (*SessionInfo, error) {
	//sess := sessions.Default(c) //.Get(consts.SESSION_NAME, c)

	userData := session.Get(web.SessionUser)

	if userData == nil {
		return nil, errors.New("session user data is nil")
	}

	var user users.User

	if err := json.Unmarshal([]byte(userData.(string)), &user); err != nil {
		return nil, err
	}

	createdAt, _ := session.Get(web.SessionCreatedAt).(string)
	expires, _ := session.Get(web.SessionExpiresAt).(string)
	csrfToken, _ := session.Get(web.SessionCsrfToken).(string)

	return &SessionInfo{AuthUser: &user,
			CreatedAt: createdAt,
			ExpiresAt: expires,
			CsrfToken: csrfToken},
		nil
}
