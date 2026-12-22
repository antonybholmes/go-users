package middleware

import (
	"net/http"

	"github.com/antonybholmes/go-users"
	"github.com/antonybholmes/go-web"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
)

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

		sessData, err := users.ReadSessionInfo(c)

		if err != nil {
			web.UnauthorizedResp(c, users.ErrInvalidSession)
			return
		}

		// Set user to the session data in the context
		c.Set(users.SessionKey, sessData)
		c.Set(users.SessionUserKey, sessData.User)

		c.Next()
	}
}
