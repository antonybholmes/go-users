package users

import (
	"fmt"
	"time"

	"github.com/antonybholmes/go-sys"
	"golang.org/x/crypto/bcrypt"
)

type (
	JwtInfo struct {
		UserId string `json:"userId"`
		//Name  string `json:"name"`
		Type string `json:"type"`
		//IpAddr  string `json:"ipAddr"`
		Expires string `json:"expires"`
	}

	User struct {
		Email     string `db:"email"`
		UserName  string `db:"username"`
		FirstName string `db:"first_name"`
		LastName  string `db:"last_name"`
	}

	AuthProvider struct {
		UpdatedAt *time.Time `json:"updatedAt"`
		Id        string     `json:"id"`
		Name      string     `json:"name"`
	}

	UserAuthProvider struct {
		UserId       *AuthUser     `json:"user"`
		AuthProvider *AuthProvider `json:"authProvider"`
		Id           string        `json:"id"`
	}

	PublicKey struct {
		Id   string `json:"id"`
		Name string `json:"name"`
		Key  string `json:"key"`
	}

	AuthUser struct {
		CreatedAt       *time.Time      `json:"createdAt"`
		EmailVerifiedAt *time.Time      `json:"-"`
		UpdatedAt       *time.Time      `json:"updatedAt"`
		Name            string          `json:"name"`
		Username        string          `json:"username"`
		Email           string          `json:"email"`
		PictureUrl      string          `json:"pictureUrl,omitempty"`
		HashedPassword  string          `json:"-"`
		Id              string          `json:"id"`
		Groups          []*RBACGroup    `json:"groups"`
		PublicKeys      []*PublicKey    `json:"publicKeys"`
		ApiKeys         []string        `json:"apiKeys"`
		AuthProviders   []*AuthProvider `json:"authProviders"`
		IsLocked        bool            `json:"isLocked"`
	}
)

// The admin view adds roles to each user as it is assumed this
// will be used for listing users for an admin dashboard where you
// may need to know every user's roles. A standard user view does not
// include roles and these are instead expected to be derived from
// the access jwt assigned to the user since this contains their
// encoded roles and is more resilient to tampering
// type AuthUserAdminView struct {
// 	Roles []string `json:"roles" db:"role"`
// 	AuthUser
// }

// func (user *AuthUser) Address() *mail.Address {
// 	return &mail.Address{Name: user.Name, Address: user.Email}
// }

func (user *AuthUser) CheckPasswordsMatch(plainPwd string) error {
	return CheckPasswordsMatch(user.HashedPassword, plainPwd)
}

func CheckPasswordsMatch(hashedPassword string, plainPwd string) error {

	// password not set, so no need to check
	if len(hashedPassword) == 0 {
		return nil
	}

	// Since we'll be getting the hashed password from the DB it
	// will be a string so we'll need to convert it to a byte slice

	//log.Printf("comp %s %s\n", string(user.HashedPassword), string(plainPwd))

	err := bcrypt.CompareHashAndPassword([]byte(hashedPassword), []byte(plainPwd))

	if err != nil {
		return fmt.Errorf("passwords do not match")
	}

	return nil
}

// func userHasRole(groups []*RBACGroup, f func(roles *sys.StringSet) bool) bool {
// 	roles := sys.NewStringSet()

// 	for _, g := range groups {
// 		for _, r := range g.Roles {
// 			roles.Add(r.Name)
// 		}
// 	}

// 	return f(roles)
// }

func HashPassword(password string) string {
	if password == "" {
		return ""
	}

	return string(sys.Must(bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)))
}
