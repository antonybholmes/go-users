package jwt

import (
	"errors"
	"fmt"

	"github.com/antonybholmes/go-users"

	"github.com/antonybholmes/go-web"

	"github.com/gin-gonic/gin"
)

// // Reads the token and parses the authorization JWT. If no jwt is present, aborts access.
// // If jwt is present it is added to the context as "user", thus subsequent handlers can
// // access it.
func UserJWTMiddleware(claimsParser *UserJWTParser) gin.HandlerFunc {

	return func(c *gin.Context) {

		claims, err := claimsParser.Parse(c)

		if err != nil {
			c.Error(err)
			c.Abort()
			return
		}

		// use pointer to token
		c.Set("user", claims)

		// Continue processing the request
		c.Next()
	}
}

// Given a JWT in the request, this middleware extracts the user from the cache
// based on the subject in the JWT and adds it to the context as "user". If the
// user cannot be found, it aborts the request.
func UserCacheJWTMiddleware(claimsParser *UserJWTParser) gin.HandlerFunc {

	return func(c *gin.Context) {

		claims, user, err := AuthUserFromJWT(c, claimsParser)
		if err != nil {
			return
		}

		// use pointer to token
		c.Set(users.UserKey, user)
		c.Set(users.TokenKey, claims)

		// Continue processing the request
		c.Next()
	}
}

// checks that user exists in context and calls f with the claims
// if it does which can be used to further validate it
func checkJWTUserExistsMiddleware(c *gin.Context, f func(c *gin.Context, claims *users.AuthUserJWTClaims)) {

	// user is a jwt
	user, err := GetJWTUserFromContext(c)

	if err != nil {
		web.UserDoesNotExistResp(c)
		c.Abort()
		return
	}

	f(c, user)
}

func JWTIsSpecificTokenTypeMiddleware(tokenType users.TokenType,
	userClaimsParser *UserJWTParser) gin.HandlerFunc {
	return func(c *gin.Context) {
		claims, err := userClaimsParser.Parse(c)

		if err != nil {
			web.UserDoesNotExistResp(c)
			c.Abort()
			return
		}

		if claims.Type != tokenType {
			web.ForbiddenResp(c, fmt.Errorf("wrong token type: %s, should be %s", claims.Type, tokenType))
			c.Abort()
			return
		}

		// use pointer to token
		c.Set("user", claims)

		// Continue processing the request
		c.Next()
	}

}

// func JWTIsAdminMiddleware() gin.HandlerFunc {
// 	return func(c *gin.Context) {
// 		checkJWTUserExistsMiddleware(c, func(c *gin.Context, claims *users.AuthUserJWTClaims) {

// 			if !users.HasAdminPermission(claims.Permissions) {
// 				web.ForbiddenResp(c, users.ErrUserIsNotAdmin)
// 				c.Abort()
// 				return
// 			}

// 			c.Next()
// 		})
// 	}
// }

// func JWTCanSigninMiddleware() gin.HandlerFunc {
// 	return func(c *gin.Context) {
// 		checkJWTUserExistsMiddleware(c, func(c *gin.Context, claims *users.AuthUserJWTClaims) {

// 			if !users.HasWebLoginPermission(claims.Permissions) {
// 				web.ForbiddenResp(c, users.ErrUserCannotLogin)
// 				c.Abort()
// 				return
// 			}

// 			c.Next()
// 		})
// 	}
// }

// Gets the JWT user claims from the context. Microservices
// should expect to find the JWT claims in the user slot.
func GetJWTUserFromContext(c *gin.Context) (*users.AuthUserJWTClaims, error) {
	v, exists := c.Get("user")
	if !exists {
		return nil, errors.New("no user in context")
	}

	user := v.(*users.AuthUserJWTClaims)

	return user, nil
}

// Enforces that there is a JWT user with permissions and calls the supplied route function with it
// func JWTUserWithPermissionsRoute(c *gin.Context, r func(c *gin.Context, user *users.AuthUserJWTClaims, isAdmin bool)) {
// 	user, err := GetJWTUserFromContext(c)

// 	if err != nil {
// 		c.Error(err)
// 		c.Abort()
// 		return
// 	}

// 	if len(user.Permissions) == 0 {
// 		web.ForbiddenResp(c, users.ErrInvalidPermissions)
// 		c.Abort()
// 		return
// 	}

// 	r(c, user, users.HasAdminPermission(user.Permissions))
// }

func GetUser(c *gin.Context) (*users.User, error) {
	v, exists := c.Get("user")

	if !exists {
		return nil, errors.New("no user in context")
	}

	user := v.(*users.User)

	return user, nil
}
