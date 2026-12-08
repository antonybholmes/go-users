package middleware

import (
	"errors"
	"time"

	"github.com/antonybholmes/go-users"
	"github.com/antonybholmes/go-web"

	webmiddleware "github.com/antonybholmes/go-web/middleware"
	"github.com/gin-contrib/sessions"

	"github.com/antonybholmes/go-sys/log"
	"github.com/gin-gonic/gin"
)

type (
	UserJWTParser struct {
		claimsParser webmiddleware.JwtClaimsParser
	}
)

// func LoggingMiddleware(logger zerolog.Logger) gin.HandlerFunc {
func LoggingMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()

		// Process the request
		c.Next()

		// Log the HTTP request details after it completes
		duration := time.Since(start)

		// Log the request information
		log.Info().Msgf("HTTP request: %s %s %d %v", c.Request.Method, c.Request.URL.Path, c.Writer.Status(), duration)
	}
}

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
