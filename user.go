package users

import (
	"context"
	"fmt"
	"net/mail"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/antonybholmes/go-sys"
	"github.com/antonybholmes/go-sys/log"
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

	// User struct {
	// 	Email     string `db:"email"`
	// 	UserName  string `db:"username"`
	// 	FirstName string `db:"first_name"`
	// 	LastName  string `db:"last_name"`
	// }

	AuthProvider struct {
		UpdatedAt *time.Time `json:"updatedAt"`
		Id        string     `json:"id"`
		Name      string     `json:"name"`
	}

	UserAuthProvider struct {
		UserId       *User         `json:"user"`
		AuthProvider *AuthProvider `json:"authProvider"`
		Id           string        `json:"id"`
	}

	// PublicKey struct {
	// 	Id   string `json:"id"`
	// 	Name string `json:"name"`
	// 	Key  string `json:"key"`
	// }

	User struct {
		CreatedAt       *time.Time      `json:"createdAt,omitempty"`
		EmailVerifiedAt *time.Time      `json:"-"`
		UpdatedAt       *time.Time      `json:"updatedAt,omitempty"`
		ID              string          `json:"id"`
		Email           string          `json:"email,omitempty"`
		Username        string          `json:"username,omitempty"`
		Name            string          `json:"name,omitempty"`
		PictureUrl      string          `json:"pictureUrl,omitempty"`
		HashedPassword  string          `json:"-"`
		Groups          []*RBACGroup    `json:"groups,omitempty"`
		AuthProviders   []*AuthProvider `json:"authProviders,omitempty"`
		ApiKeys         []string        `json:"apiKeys,omitempty"`
		IsLocked        bool            `json:"isLocked,omitempty"`
	}

	UserDB interface {
		NumUsers(ctx context.Context) (int, error)

		Users(ctx context.Context, records int, offset int) ([]*User, error)

		DeleteUser(ctx context.Context, publicId string) error

		// find a user by their email address, returns
		// an error if not found
		FindUserByEmail(ctx context.Context, email *mail.Address) (*User, error)

		FindUserByUsername(ctx context.Context, username string) (*User, error)

		// Find user by their uuid (public ID)
		FindUserById(ctx context.Context, id string) (*User, error)

		FindUserByApiKey(ctx context.Context, key string) (*User, error)

		Roles(ctx context.Context) ([]*RBACRole, error)
		Groups(ctx context.Context) ([]*RBACGroup, error)

		FindRoleByName(ctx context.Context, name string) (*RBACRole, error)
		FindGroupById(ctx context.Context, id string) (*RBACGroup, error)
		FindGroupByName(ctx context.Context, name string) (*RBACGroup, error)

		// Mark a user's email as verified
		SetEmailIsVerified(ctx context.Context, user *User) (*time.Time, error)

		// change a user's username. AdminMode allows changing other users' usernames
		// and bypasses certain checks and is for use by administrators only.
		SetUsername(ctx context.Context, user *User, username string, adminMode bool) (string, error)

		// change a user's password
		SetPassword(ctx context.Context, user *User, password string, adminMode bool) (string, error)

		// update user info
		SetUserInfo(ctx context.Context, user *User,
			username string,
			name string,
			adminMode bool) error

		// change a user's email address
		SetEmailAddress(ctx context.Context, user *User, address *mail.Address, adminMode bool) error

		SetPictureUrl(ctx context.Context, user *User, pictureUrl string, adminMode bool) error

		// set a user's groups
		SetUserGroups(ctx context.Context, user *User, groups []string, adminMode bool) error

		// add a group to a user
		AddUserToGroup(ctx context.Context, user *User, group *RBACGroup, adminMode bool) error

		// create a new api key for a user, adminMode allows creating keys for other users
		CreateApiKeyForUser(ctx context.Context, user *User, adminMode bool) error

		CreateUserFromSignup(ctx context.Context, user *UserBodyReq) (*User, error)

		// assumes email is verified by OAuth2 provider so will auto
		// create an account if one doesn't exist for the email address
		CreateUserFromOAuth2(ctx context.Context, email *mail.Address,
			name string,
			pictureUrl string,
			authProvider string) (*User, error)

		// create a complete new user, this is more for
		// traditional logins, generally CreateUserFromOAuth2 is preferred
		CreateOrUpdateUser(ctx context.Context, email *mail.Address,
			userName string,
			password string,
			name string,
			pictureUrl string,
			emailIsVerified bool,
			authProvider string,
			adminMode bool) (*User, error)

		CreateUser(ctx context.Context, email *mail.Address,
			userName string,
			password string,
			name string,
			pictureUrl string,
			emailIsVerified bool,
			authProvider string,
			adminMode bool) (*User, error)
	}
)

const (
	MinPasswordLength = 8
	MaxPasswordLength = 256
	MinNameLength     = 3

	EpochDate = "1970-01-01"

	// allowed special characters in passwords
	allowedSpecial = "@$!%*#&.^~-"

	// 1970-01-01 mysql
	//EmailNotVerifiedDate time.Duration = 62167219200 //31556995200

)

var (
	//PasswordRegex = regexp.MustCompile(`^[A-Za-z\d@\$!%\*#\$&\.\~\^\-]*$`)
	EmailRegex    = regexp.MustCompile(`^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`) //^\w+([\.\_\-]\w+)*@\w+([\.\_\-]\w+)*\.[a-zA-Z]{2,}$`)
	UsernameRegex = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	// name can be empty or contain letters, numbers, spaces, dashes, and underscores
	NameRegex = regexp.MustCompile(`^[A-Za-z]+(?:[\s'-][A-Za-z]+)*$`) //^[\w\- ]*$`)

	//EmailNotVerifiedDate time.Time = time.Unix(0, 0).UTC() // 1970-01-01 00:00:00

	// allowedSpecial = map[rune]struct{}{
	// 	'@': {}, '$': {}, '!': {}, '%': {}, '*': {}, '#': {}, '&': {}, '.': {}, '^': {}, '~': {}, '-': {},
	// }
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

func NewBasicUser(id, email string) *User {
	return &User{
		ID:    id,
		Email: email,
	}
}

func (user *User) CheckPasswordsMatch(plainPwd string) error {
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

// Make sure password meets requirements
func CheckPassword(password string) error {
	// empty passwords are a special case used to indicate
	// passwordless only login
	if password == "" {
		return nil
	}

	if len(password) < MinPasswordLength {
		return NewAccountError(fmt.Sprintf("min password length is %d", MinPasswordLength))
	}

	// do not allow overly long passwords, but 256 should be plenty and
	// this is mainly to prevent abuse and is software imposed so can
	// be raised if needed since the database doen't limit it
	if len(password) > MaxPasswordLength {
		return NewAccountError(fmt.Sprintf("max password length is %d", MaxPasswordLength))
	}

	// if !PasswordRegex.MatchString(password) {
	// 	return NewAccountError("invalid password")
	// }

	var hasUpper, hasLower, hasDigit, hasSpecial bool

	for _, ch := range password {
		switch {
		case unicode.IsUpper(ch):
			hasUpper = true
		case unicode.IsLower(ch):
			hasLower = true
		case unicode.IsDigit(ch):
			hasDigit = true
		case strings.ContainsRune(allowedSpecial, ch):
			hasSpecial = true
		default:
			// Invalid character not allowed
			return NewAccountError("invalid chars in password")
		}
	}

	if !hasUpper {
		return NewAccountError("password must contain at least one uppercase letter")
	}

	if !hasLower {
		return NewAccountError("password must contain at least one lowercase letter")
	}

	if !hasDigit {
		return NewAccountError("password must contain at least one digit")
	}

	if !hasSpecial {
		return NewAccountError("password must contain at least one special character from " + allowedSpecial)
	}

	return nil
}

// Make sure password meets requirements
func CheckUsername(username string) error {
	if len(username) < MinNameLength {
		return NewAccountError(fmt.Sprintf("username %s must be at least %d characters", username, MinNameLength))
	}

	log.Debug().Msgf("checking username: %s %v", username, EmailRegex.MatchString(username))

	// if either a valid username or email, it's ok
	if UsernameRegex.MatchString(username) || EmailRegex.MatchString(username) {
		return nil
	}

	return NewAccountError(username + " is an invalid username")
}

// Make sure name meets requirements which is either a personal name or email address
// There is no requirement for a name to be provided and no minimum length
// but if one is provided it must be well formed. A name containing @ will be
// treated as an email address so it must match an email format otherwise. Personal
// names are looser, but must only contain letters, spaces, dashes or apostrophes
func CheckName(name string) error {
	if len(name) == 0 {
		return nil
	}

	// if either a valid name or email, it's ok
	if NameRegex.MatchString(name) || EmailRegex.MatchString(name) {
		return nil
	}

	// if not valid email address throw error
	// if !isEmail {
	// 	return NewAccountError(fmt.Sprintf("name %s is not a valid email address", name))
	// }

	// asssume it's meant to be a personal name
	return NewAccountError(name + " is not a valid name")
}
