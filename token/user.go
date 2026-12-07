package token

import "github.com/antonybholmes/go-users"

// Convert user claims to a basic AuthUser instance.
// This is for instances where we don't need a db lookup
func BasicUserFromJwtUser(claims *AuthUserJwtClaims) *users.User {
	return users.NewBasicUser(claims.Subject, claims.Email)
}
