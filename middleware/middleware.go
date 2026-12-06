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

// Create a permissions middleware to verify jwt roles on a token
// func JwtHasRoleMiddleware(roles ...string) gin.HandlerFunc {

// 	//roleSet := sys.NewStringSet().UpdateFromList(roles)

// 	return func(c *gin.Context) {
// 		checkJWTUserExistsMiddleware(c, func(c *gin.Context, claims *auth.AuthUserJwtClaims) {

// 			//log.Debug().Msgf("claims %v", claims)

// 			// if we are not an admin, lets see what roles
// 			// we have and if they match the valid list
// 			if !auth.HasAdminRole(claims.Roles) {
// 				userRoles := sys.NewStringSet().ListUpdate(auth.FlattenRoles(claims.Roles))

// 				if !userRoles.ListContains(roles) {
// 					web.ForbiddenResp(c, auth.ErrInvalidRoles)
// 					return
// 				}
// 			}

// 			c.Next()
// 		})
// 	}
// }

// func JwtHasPermissionsMiddleware(permissions ...string) gin.HandlerFunc {

// 	//roleSet := sys.NewStringSet().UpdateFromList(roles)

// 	return func(c *gin.Context) {
// 		checkJWTUserExistsMiddleware(c, func(c *gin.Context, claims *token.AuthUserJwtClaims) {

// 			//log.Debug().Msgf("claims %v", claims)

// 			// if we are not an admin, lets see what roles
// 			// we have and if they match the valid list
// 			if !auth.HasAdminPermission(claims.Permissions) {

// 				found := false

// 				for _, p := range permissions {
// 					if slices.Contains(claims.Permissions, p) {
// 						found = true

// 						break
// 					}
// 				}

// 				if !found {
// 					web.ForbiddenResp(c, auth.ErrInvalidPermissions)
// 					return
// 				}
// 			}

// 			c.Next()
// 		})
// 	}
// }

// func JwtHasRDFRoleMiddleware() gin.HandlerFunc {
// 	return JwtHasRoleMiddleware("RDF")
// }

// func JwtHasRDFPermMiddleware() gin.HandlerFunc {
// 	return JwtHasPermissionsMiddleware("rdf:view")
// }

func GetUser(c *gin.Context) (*users.AuthUser, error) {

	v, exists := c.Get("user")

	if !exists {
		return nil, errors.New("no user in context")
	}

	user := v.(*users.AuthUser)

	return user, nil
}
