package middleware

import (
	"errors"
	"fmt"

	"github.com/antonybholmes/go-users"
	"github.com/antonybholmes/go-users/token"
	"github.com/antonybholmes/go-web"
	webmiddleware "github.com/antonybholmes/go-web/middleware"

	"github.com/gin-gonic/gin"
)

type (
	UserJWTParser struct {
		claimsParser webmiddleware.JwtClaimsParser
	}
)

func GetUser(c *gin.Context) (*users.User, error) {

	v, exists := c.Get("user")

	if !exists {
		return nil, errors.New("no user in context")
	}

	user := v.(*users.User)

	return user, nil
}

// Uses the a generic claims parser to parse the JWT
// stored in the bearer header specifically for AuthUserJwtClaims
func NewUserJWTParser(claimsParser webmiddleware.JwtClaimsParser) *UserJWTParser {
	return &UserJWTParser{claimsParser: claimsParser}
}

// Get the user claims from the bearer token in the request header.
func (p *UserJWTParser) Parse(c *gin.Context) (*token.AuthUserJwtClaims, error) {
	tokenString, err := token.ParseToken(c)

	if err != nil {
		return nil, err
	}

	claims := token.AuthUserJwtClaims{}

	err = p.claimsParser.Parse(tokenString, &claims)

	if err != nil {
		return nil, err
	}

	return &claims, nil
}

// Handler for running directly as middleware
func (p *UserJWTParser) Handler(c *gin.Context) {
	claims, err := p.Parse(c)

	if err != nil {
		web.UserDoesNotExistResp(c)
		return
	}

	// use pointer to token
	c.Set("user", claims)

	// Continue processing the request
	c.Next()
}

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

// checks that user exists in context and calls f with the claims
// if it does which can be used to further validate it
func checkJWTUserExistsMiddleware(c *gin.Context, f func(c *gin.Context, claims *token.AuthUserJwtClaims)) {

	// user is a jwt
	user, err := GetJwtUser(c)

	if err != nil {
		web.UserDoesNotExistResp(c)
		c.Abort()
		return
	}

	f(c, user)
}

func JWTIsSpecificTokenTypeMiddleware(tokenType token.TokenType,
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

func JwtIsAdminMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		checkJWTUserExistsMiddleware(c, func(c *gin.Context, claims *token.AuthUserJwtClaims) {

			if !users.HasAdminPermission(claims.Permissions) {
				web.ForbiddenResp(c, users.ErrUserIsNotAdmin)
				c.Abort()
				return
			}

			c.Next()
		})
	}
}

func JwtCanSigninMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		checkJWTUserExistsMiddleware(c, func(c *gin.Context, claims *token.AuthUserJwtClaims) {

			if !users.HasWebLoginPermission(claims.Permissions) {
				web.ForbiddenResp(c, users.ErrUserCannotLogin)
				c.Abort()
				return
			}

			c.Next()
		})
	}
}

// Gets the JWT user claims from the context. Microservices
// should expect to find the JWT claims in the user slot.
func GetJwtUser(c *gin.Context) (*token.AuthUserJwtClaims, error) {

	v, exists := c.Get("user")

	if !exists {
		return nil, errors.New("no user in context")
	}

	user := v.(*token.AuthUserJwtClaims)

	return user, nil
}

// Enforces that there is a JWT user with permissions and calls the supplied route function with it
func JwtUserWithPermissionsRoute(c *gin.Context, r func(c *gin.Context, isAdmin bool, user *token.AuthUserJwtClaims)) {
	user, err := GetJwtUser(c)

	if err != nil {
		c.Error(err)
		c.Abort()
		return
	}

	if len(user.Permissions) == 0 {
		web.ForbiddenResp(c, users.ErrInvalidPermissions)
		c.Abort()
		return
	}

	r(c, users.HasAdminPermission(user.Permissions), user)
}
