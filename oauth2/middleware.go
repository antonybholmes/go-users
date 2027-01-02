package oauth2

import (
	"crypto/rsa"
	"fmt"

	"github.com/antonybholmes/go-sys/env"
	"github.com/antonybholmes/go-users"

	"github.com/antonybholmes/go-web"
	"github.com/antonybholmes/go-web/middleware"
	"github.com/gin-gonic/gin"
)

var (
	ErrInvalidAuth0Token    = middleware.NewTokenError("invalid auth0 token")
	ErrInvalidClerkToken    = middleware.NewTokenError("invalid clerk token")
	ErrInvalidSupabaseToken = middleware.NewTokenError("invalid supabase token")
)

func JWTAuth0Middleware(rsaPublicKey *rsa.PublicKey) gin.HandlerFunc {

	claimsParser := middleware.NewJwtClaimsRSAParser(rsaPublicKey)

	return func(c *gin.Context) {

		tokenString, err := users.ParseToken(c)

		if err != nil {
			web.UnauthorizedResp(c, ErrInvalidAuth0Token)
			return
		}

		claims := users.Auth0TokenClaims{}

		err = claimsParser.Parse(tokenString, &claims)

		if err != nil {
			web.UnauthorizedResp(c, ErrInvalidAuth0Token)
			return
		}

		// use pointer to token
		c.Set(users.UserKey, &claims)

		// Continue processing the request
		c.Next()
	}
}

func JWTClerkMiddleware(rsaPublicKey *rsa.PublicKey) gin.HandlerFunc {
	claimsParser := middleware.NewJwtClaimsRSAParser(rsaPublicKey)

	return func(c *gin.Context) {

		tokenString, err := users.ParseToken(c)

		if err != nil {
			web.UnauthorizedResp(c, ErrInvalidClerkToken)
			return
		}

		claims := users.ClerkTokenClaims{}

		if err = claimsParser.Parse(tokenString, &claims); err != nil {
			c.Error(err)
			c.Abort()
			return
		}

		env.Debug().Msgf("%v %s", claims, claims.Email)

		// use pointer to token
		c.Set(users.UserKey, &claims)

		// Continue processing the request
		c.Next()
	}
}

func JWTSupabaseMiddleware(secret string) gin.HandlerFunc {
	claimsParser := middleware.NewJwtClaimsHMACParser(secret)

	return func(c *gin.Context) {

		tokenString, err := users.ParseToken(c)

		if err != nil {
			web.UnauthorizedResp(c, ErrInvalidSupabaseToken)
			return
		}

		claims := users.SupabaseTokenClaims{}

		env.Debug().Msgf("token %s", tokenString)

		if err = claimsParser.Parse(tokenString, &claims); err != nil {
			c.Error(err)
			c.Abort()
			return
		}

		// use pointer to token
		c.Set(users.UserKey, &claims)

		// Continue processing the request
		c.Next()
	}
}

// OpenID Connect JWT Middleware
func JWTOIDCMiddleware(verifier *OIDCVerifier) gin.HandlerFunc {
	return func(c *gin.Context) {
		tokenString, err := users.ParseToken(c)

		if err != nil {
			web.UnauthorizedResp(c, middleware.NewTokenError(fmt.Sprintf("token is not valid: %s", err.Error())))
			return
		}

		// Verify the token
		claims, err := verifier.Verify(tokenString)

		if err != nil {
			web.UnauthorizedResp(c, middleware.NewTokenError(fmt.Sprintf("could not verify token, %s", err.Error())))
			return
		}

		// Store claims in context for downstream handlers
		c.Set(users.UserKey, claims)
		c.Next()
	}
}
