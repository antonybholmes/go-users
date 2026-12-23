package session

import (
	"net/http"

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
func SessionIsValidMiddleware(store *SessionStore) gin.HandlerFunc {
	return func(c *gin.Context) {

		// Read the session info from the session store and validate it.
		sessData, err := store.ReadSessionData(c)

		if err != nil {
			web.UnauthorizedResp(c, ErrInvalidSession)
			return
		}

		// Set user to the session data in the context
		c.Set(SessionKey, sessData)
		//c.Set(SessionUserKey, sessData.User)

		c.Next()
	}
}
