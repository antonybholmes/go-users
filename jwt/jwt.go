package jwt

import (
	"uuid"

	"github.com/antonybholmes/go-users"
	usercache "github.com/antonybholmes/go-users/cache/user"
	"github.com/antonybholmes/go-web"
	webmiddleware "github.com/antonybholmes/go-web/middleware"
	"github.com/gin-gonic/gin"
)

type (
	UserJWTParser struct {
		claimsParser webmiddleware.JwtClaimsParser
	}
)

// Uses the a generic claims parser to parse the JWT
// stored in the bearer header specifically for AuthUserJwtClaims
func NewUserJWTParser(claimsParser webmiddleware.JwtClaimsParser) *UserJWTParser {
	return &UserJWTParser{claimsParser: claimsParser}
}

// Get the user claims from the bearer token in the request header.
func (p *UserJWTParser) Parse(c *gin.Context) (*users.AuthUserJWTClaims, error) {
	tokenString, err := users.ParseToken(c)

	if err != nil {
		return nil, err
	}

	claims := users.AuthUserJWTClaims{}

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

// AuthUserFromJWT extracts the user and claims from the JWT in the request context.
// It returns the claims, the user, and any error encountered. If the user cannot be found,
// it aborts the request and returns an error. The user is obtained from the cache based on the subject in the JWT.
func AuthUserFromJWT(c *gin.Context, claimsParser *UserJWTParser) (*users.AuthUserJWTClaims, *users.User, error) {

	claims, err := claimsParser.Parse(c)

	if err != nil {
		c.Error(err)
		c.Abort()
		return nil, nil, err
	}

	userID, err := uuid.Parse(claims.Subject)
	if err != nil {
		return nil, nil, err
	}

	user, err := usercache.Get(c.Request.Context(), userID)
	if err != nil {
		c.Error(err)
		c.Abort()
		return nil, nil, err
	}

	return claims, user, nil
}
