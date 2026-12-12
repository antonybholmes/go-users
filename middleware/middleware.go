package middleware

import (
	"errors"

	"github.com/antonybholmes/go-users"
	"github.com/antonybholmes/go-web"

	webmiddleware "github.com/antonybholmes/go-web/middleware"
	"github.com/gin-contrib/sessions"

	"github.com/gin-gonic/gin"
)

type (
	UserJWTParser struct {
		claimsParser webmiddleware.JwtClaimsParser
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

func GetUser(c *gin.Context) (*users.User, error) {

	v, exists := c.Get("user")

	if !exists {
		return nil, errors.New("no user in context")
	}

	user := v.(*users.User)

	return user, nil
}
