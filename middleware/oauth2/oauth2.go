package oauth2

import (
	"crypto/rsa"

	"github.com/antonybholmes/go-sys/log"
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
		c.Set("user", &claims)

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

		err = claimsParser.Parse(tokenString, &claims)

		if err != nil {
			c.Error(err)
			c.Abort()
			return
		}

		log.Debug().Msgf("%v %s", claims, claims.Email)

		// use pointer to token
		c.Set("user", &claims)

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

		log.Debug().Msgf("token %s", tokenString)

		err = claimsParser.Parse(tokenString, &claims)

		if err != nil {
			c.Error(err)
			c.Abort()
			return
		}

		log.Debug().Msgf("%v %s %s", claims, claims.Email, claims.UserMetadata.DisplayName)

		// use pointer to token
		c.Set("user", &claims)

		// Continue processing the request
		c.Next()
	}
}
