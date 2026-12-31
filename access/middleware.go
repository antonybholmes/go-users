package access

import (
	"github.com/antonybholmes/go-sys/env"
	"github.com/antonybholmes/go-users/jwt"

	"github.com/antonybholmes/go-web"

	"github.com/gin-gonic/gin"
)

// AccessTokenRulesMiddleware checks if the user has access based on the access token
// and the rules defined in the rule engine.
func TokenRulesMiddleware(claimsParser *jwt.UserJWTParser, ruleEngine *RuleEngine) gin.HandlerFunc {
	// create a function that extracts user from context

	return func(c *gin.Context) {
		claims, user, err := jwt.AuthUserFromJWT(c, claimsParser)

		if err != nil {
			web.UnauthorizedResp(c, err)
			c.Abort()
			return
		}

		env.Debug().Msgf("parsing user token: %v, claims: %v, err: %v", user, claims, err)

		// // check it is an access token
		// if claims.Type != users.TokenTypeAccess {
		// 	web.ForbiddenResp(c, fmt.Errorf("invalid token type"))
		// 	c.Abort()
		// 	return
		// }

		// Use the route engine to check access based on the path, user token type and the permissions in the token
		if err = ruleEngine.IsAccessAllowed(
			c.FullPath(),
			MethodType(c.Request.Method),
			claims.Type,
			claims.Audience,
			user); err != nil {
			env.Debug().Msgf("access denied: %v", err)
			web.ForbiddenResp(c, err)
			c.Abort()
			return
		}

		// use pointer to token
		c.Set("user", user)

		c.Next()

	}
}
