package users

import (
	"context"
	"time"
	"uuid"

	sysdb "github.com/antonybholmes/go-sys/db"
	"github.com/antonybholmes/go-users/client"
	webforms "github.com/antonybholmes/go-web/forms"
)

type (
	UserDB interface {
		NumUsers(ctx context.Context) (int, error)

		Users(ctx context.Context, page *sysdb.RecordPage) (*UserSearchResults, error)

		DeleteUser(ctx context.Context, id uuid.UUID) error

		// find a user by their email address, returns
		// an error if not found
		FindUserByEmail(ctx context.Context, email *webforms.EmailAddress) (*User, error)

		//FindUserByUsername(ctx context.Context, username string) (*User, error)

		// Find user by their uuid (public ID)
		FindUserByID(ctx context.Context, id uuid.UUID) (*User, error)

		FindUserByApiKey(ctx context.Context, key uuid.UUID) (*User, error)

		Roles(ctx context.Context) ([]*RBACRole, error)
		Groups(ctx context.Context) ([]*RBACGroup, error)

		FindRoleByName(ctx context.Context, name string) (*RBACRole, error)
		FindRoleByID(ctx context.Context, id uuid.UUID) (*RBACRole, error)
		//FindGroupByID(ctx context.Context, id uuid.UUID) (*RBACGroup, error)
		//FindGroupByName(ctx context.Context, name string) (*RBACGroup, error)

		// Mark a user's email as verified
		SetEmailIsVerified(ctx context.Context, user *User) (*time.Time, error)

		// change a user's username. AdminMode allows changing other users' usernames
		// and bypasses certain checks and is for use by administrators only.
		// SetUsername(ctx context.Context,
		// 	user *User,
		// 	username string,
		// 	adminMode bool) (string, error)

		// change a user's password
		SetPassword(ctx context.Context,
			user *User,
			password string,
			adminMode bool) (string, error)

		// update user info
		SetUserInfo(ctx context.Context,
			user *User,
			name string,
			adminMode bool) error

		// change a user's email address
		SetEmailAddress(ctx context.Context,
			user *User,
			address *webforms.EmailAddress,
			adminMode bool) error

		SetPictureUrl(ctx context.Context,
			user *User,
			pictureUrl string,
			adminMode bool) error

		// set a user's groups
		SetUserGroups(ctx context.Context,
			user *User,
			groups []uuid.UUID,
			adminMode bool) error

		// add a group to a user
		// AddUserToGroup(ctx context.Context, user *User,
		// 	group *RBACGroup,
		// 	adminMode bool) error

		// create a new api key for a user, adminMode allows creating keys for other users
		CreateApiKeyForUser(ctx context.Context, user *User, adminMode bool) error

		CreateUserFromSignup(ctx context.Context, user *UserBodyReq, location *client.ClientInfo) (*User, error)

		// assumes email is verified by OAuth2 provider so will auto
		// create an account if one doesn't exist for the email address
		CreateUserFromOAuth2(ctx context.Context,
			email *webforms.EmailAddress,
			name string,
			pictureUrl string,
			authProvider string,
			timezone *client.ClientInfo) (*User, error)

		// create a complete new user, this is more for
		// traditional logins, generally CreateUserFromOAuth2 is preferred
		// CreateOrUpdateUser(ctx context.Context,
		// 	email *mail.Address,
		// 	userName string,
		// 	password string,
		// 	name string,
		// 	pictureUrl string,
		// 	emailIsVerified bool,
		// 	authProvider string,
		// 	adminMode bool) (*User, error)

		CreateUser(ctx context.Context,
			email *webforms.EmailAddress,
			//userName string,
			password string,
			name string,
			pictureUrl string,
			emailIsVerified bool,
			authProvider string,
			adminMode bool,
			timezone *client.ClientInfo) (*User, error)
	}

	UserSearchResults struct {
		Stats *sysdb.RecordStats
		Users []*User
	}
)

func NewUserSearchResults(users []*User, stats *sysdb.RecordStats) *UserSearchResults {
	return &UserSearchResults{
		Stats: stats,
		Users: users,
	}
}
