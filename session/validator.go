package session

import (
	"errors"
	"uuid"

	"github.com/antonybholmes/go-users"
	webforms "github.com/antonybholmes/go-web/forms"

	sysdb "github.com/antonybholmes/go-sys/db"
	"github.com/antonybholmes/go-users/client"

	"github.com/antonybholmes/go-web/middleware"
	webquery "github.com/antonybholmes/go-web/query"

	usercache "github.com/antonybholmes/go-users/cache/user"

	"github.com/gin-gonic/gin"
)

//
// Standardized data checkers for checking header and body contain
// the correct data for a route
//

type (
	Validator struct {
		//UserDB      UserDB
		Err         error
		c           *gin.Context
		Email       *webforms.EmailAddress
		UserBodyReq *users.UserBodyReq
		//SessionInfo *SessionInfo
		User *users.User

		userDB *users.UserDB
		store  *SessionStore

		Claims *users.AuthUserJWTClaims
		Page   *sysdb.RecordPage
		//Timezone    *time.Location
		ClientInfo *client.ClientInfo

		IDs []uuid.UUID
		ID  uuid.UUID
	}

	// We want to extract a list of UUIDs from the query/param string.
	UUIDListQuery struct {
		IDs []uuid.UUID `form:"ids,parser=encoding.TextUnmarshaler" collection_format:"csv" json:"ids"`
	}

	UUIDParam struct {
		ID uuid.UUID `uri:"id,parser=encoding.TextUnmarshaler" binding:"required"`
	}
)

const (
	UserKey = "user"
)

func NewValidator(c *gin.Context) *Validator {
	return &Validator{
		c:    c,
		Page: sysdb.DefaultRecordPage,
	}

}

// Returns the validator if no errors have been encountered so far
// otherwise returns an error
func (v *Validator) Ok() (*Validator, error) {
	if v.Err != nil {
		return nil, v.Err
	} else {
		return v, nil
	}
}

// If the validator does not encounter errors, it will run the success function
// allowing you to extract data from the validator, otherwise it returns an error
// without running the function
func (v *Validator) Success(success func(validator *Validator)) {

	if v.Err != nil {
		v.c.Error(v.Err)
		return
	}

	success(v)
}

func (v *Validator) SetUserDB(userDB *users.UserDB) *Validator {
	v.userDB = userDB
	return v
}

func (v *Validator) SetSessionStore(store *SessionStore) *Validator {
	v.store = store
	return v
}

func (v *Validator) ParseSignInRequestBody() *Validator {
	if v.Err != nil {
		return v
	}

	if v.UserBodyReq == nil {
		var req users.UserBodyReq

		err := v.c.ShouldBindJSON(&req)

		if err != nil {
			v.Err = err
		} else {
			v.UserBodyReq = &req
		}
	}

	return v
}

// func (v *Validator) CheckUsernameIsWellFormed() *Validator {
// 	v.ParseSignInRequestBody()

// 	if v.Err != nil {
// 		return v
// 	}

// 	//log.Debug().Msgf("check username well formed %s", validator.SignInBodyReq.Username)

// 	err := CheckUsername(v.UserBodyReq.Username)

// 	if err != nil {
// 		log.Debug().Msgf("check user name err %s", err)
// 		v.Err = err
// 	}

// 	return v
// }

func (v *Validator) CheckEmail() *Validator {

	v.ParseSignInRequestBody()

	if v.Err != nil {
		return v
	}

	v.Email = v.UserBodyReq.Email

	return v
}

// func (v *Validator) CheckTimezone() *Validator {

// 	if v.Err != nil {
// 		return v
// 	}

// 	timezone, err := webmiddleware.GetTimezone(v.c)

// 	if err != nil {
// 		v.Err = err
// 	}

// 	v.Timezone = timezone

// 	return v
// }

func (v *Validator) CheckClientInfo() *Validator {

	if v.Err != nil {
		return v
	}

	clientInfo, err := client.GetClientInfo(v.c)

	if err != nil {
		v.Err = err
	}

	v.ClientInfo = clientInfo

	return v
}

func (v *Validator) LoadAuthUserFromBodyID() *Validator {

	if v.Err != nil {
		return v
	}

	authUser, err := v.userDB.FindUserByID(v.c.Request.Context(), v.UserBodyReq.ID, false)

	if err != nil {
		v.Err = users.ErrUserDoesNotExist
	} else {
		v.User = authUser
	}

	return v
}

func (v *Validator) LoadAuthUserFromEmail() *Validator {
	v.CheckEmail()

	if v.Err != nil {
		return v
	}

	authUser, err := v.userDB.FindUserByEmail(v.c.Request.Context(), v.Email, false)

	if err != nil {
		v.Err = users.ErrUserDoesNotExist
	} else {
		v.User = authUser
	}

	return v

}

// func (v *Validator) LoadAuthUserFromUsername(userDB UserDB) *Validator {
// 	v.ParseSignInRequestBody()

// 	if v.Err != nil {
// 		return v
// 	}

// 	authUser, err := userDB.FindUserByUsername(v.c.Request.Context(), v.UserBodyReq.Username)

// 	if err != nil {
// 		v.Err = ErrUserDoesNotExist
// 	} else {
// 		v.AuthUser = authUser
// 	}

// 	return v
// }

// func (v *Validator) LoadSessionInfo() *Validator {

// 	if v.Err != nil {
// 		return v
// 	}

// 	if v.store == nil {
// 		v.Err = errors.New("session store not set")
// 		return v
// 	}

// 	sessionData, err := v.store.ReadSessionData(v.c)

// 	if err != nil {
// 		v.Err = errors.New("user not in session")
// 		return v
// 	}

// 	v.SessionInfo = sessionData

// 	return v
// }

// Loads the authenticated user from the session. This is
// a lesser used feature as most routes use LoadAuthUserFromToken instead
// since they use token based auth.
func (v *Validator) LoadUserFromSession() *Validator {

	if v.Err != nil {
		return v
	}

	if v.store == nil {
		v.Err = errors.New("session store not set")
		return v
	}

	sessionData, err := v.store.ReadSessionData(v.c)

	if err != nil {
		v.Err = errors.New("user not in session")
		return v
	}

	user, ok := usercache.Get(v.c.Request.Context(), sessionData.User)

	if !ok {
		user, err = v.userDB.FindUserByID(v.c.Request.Context(), sessionData.User, false)
		if err != nil {
			v.Err = users.ErrUserDoesNotExist
			return v
		}

		usercache.Set(v.c.Request.Context(), user)
	}

	// v.SessionInfo = &SessionInfo{
	// 	CreatedAt: sessionData.CreatedAt,
	// 	ExpiresAt: sessionData.ExpiresAt,
	// 	User:      user,
	// }
	v.User = user

	return v
}

func (v *Validator) UserIsLoaded() *Validator {
	if v.Err != nil {
		return v
	}

	if v.User == nil {
		v.Err = users.NewAccountError("no auth user")
	}

	return v
}

func (v *Validator) UserHasVerifiedEmailAddress() *Validator {
	v.UserIsLoaded()

	if v.Err != nil {
		return v
	}

	if v.User.EmailVerifiedAt == nil {
		v.Err = users.NewAccountError("email address not verified")
	}

	return v
}

// If using jwt middleware, token is put into user variable
// and we can extract data from the jwt
func (v *Validator) LoadTokenClaims() *Validator {
	if v.Err != nil {
		return v
	}

	if v.Claims == nil {
		user, ok := v.c.Get(UserKey)

		if !ok {
			v.Err = errors.New("no user in context")
			return v
		}

		v.Claims = user.(*users.AuthUserJWTClaims)

	}

	return v
}

// Extracts public id from token, checks user exists and calls success function.
// If claims argument is nil, function will search for claims automatically.
// If claims are supplied, this step is skipped. This is so this function can
// be nested in other call backs that may have already extracted the claims
// without having to repeat this part.
func (v *Validator) LoadAuthUserFromToken() *Validator {
	v.LoadTokenClaims()

	if v.Err != nil {
		return v
	}

	userID, err := uuid.Parse(v.Claims.Subject)

	if err != nil {
		v.Err = err
		return v
	}

	// Check cache first
	user, ok := usercache.Get(v.c.Request.Context(), userID)

	if ok {
		v.User = user
		return v
	}

	if v.userDB == nil {
		v.Err = users.NewAccountError("no userDB provided")
		return v
	}

	user, err = v.userDB.FindUserByID(v.c.Request.Context(), userID, false)

	if err != nil {
		v.Err = users.ErrUserDoesNotExist
	} else {
		v.User = user
	}

	return v
}

// AddAccessControlToUser adds access control information to the user.
// func (v *Validator) AddAccessControlToUser(userDB *users.UserDB) *Validator {
// 	if v.Err != nil {
// 		return v
// 	}

// 	if (v.userDB == nil) {
// 		v.Err = users.NewAccountError("no userDB provided")
// 		return v
// 	}

// 	if v.User == nil {
// 		v.Err = users.NewAccountError("no auth user")
// 		return v
// 	}

// 	// Populate user with access control information.
// 	if err := userDB.AddAccessControlToUser(v.c.Request.Context(), false, v.User); err != nil {
// 		v.Err = err
// 	}

// 	return v
// }

// AddLoginHistory adds login history information to the user.
// func (v *Validator) AddLoginHistoryToUser(loginHistory int) *Validator {
// 	if v.Err != nil {
// 		return v
// 	}

// 	if v.User == nil {
// 		v.Err = users.NewAccountError("no auth user")
// 		return v
// 	}

// 	if v.userDB == nil {
// 		v.Err = users.NewAccountError("no userDB provided")
// 		return v
// 	}

// 	if err := v.userDB.AddLoginHistoryToUser(v.c.Request.Context(), loginHistory, false, v.User); err != nil {
// 		v.Err = err
// 	}

// 	return v
// }

// LoadBasicUserFromToken loads a minimal user object from the token claims, including ID and Email.
func (v *Validator) LoadBasicUserFromToken() *Validator {
	v.LoadTokenClaims()

	if v.Err != nil {
		return v
	}

	userId, err := uuid.Parse(v.Claims.Subject)

	if err != nil {
		v.Err = err
		return v
	}

	v.User = &users.User{ID: userId, Email: v.Claims.Email}

	return v
}

func (v *Validator) CheckIsValidRefreshToken() *Validator {
	v.LoadTokenClaims()

	if v.Err != nil {
		return v
	}

	if v.Claims.Type != users.TokenTypeRefresh {
		v.Err = middleware.NewTokenError("no refresh token")
	}

	return v

}

func (v *Validator) CheckIsValidAccessToken() *Validator {
	v.LoadTokenClaims()

	if v.Err != nil {
		return v
	}

	if v.Claims.Type != users.TokenTypeAccess {
		v.Err = middleware.NewTokenError("no access token")
	}

	return v
}

// CheckPageQuery parses the page and pageSize query parameters, defaulting to 1 and 20.
func (v *Validator) CheckPageQuery() *Validator {
	if v.Err != nil {
		return v
	}

	var params webquery.PageQueryParams
	if err := v.c.ShouldBindQuery(&params); err != nil {
		v.Err = err
		return v
	}

	v.Page = sysdb.NewRecordPage(params.Page, params.PageSize)

	return v
}

// CheckUUIDListQuery parses the ids query parameter as a comma-separated list of UUIDs.
func (v *Validator) CheckUUIDListQuery() *Validator {
	if v.Err != nil {
		return v
	}

	params := UUIDListQuery{
		IDs: []uuid.UUID{},
	}

	if err := v.c.ShouldBindQuery(&params); err != nil {
		v.Err = err
		return v
	}

	v.IDs = params.IDs

	return v
}

// CheckUUIDListBody parses the ids JSON body as a list of UUIDs.
func (v *Validator) CheckUUIDListBody() *Validator {
	if v.Err != nil {
		return v
	}

	params := UUIDListQuery{
		IDs: []uuid.UUID{},
	}

	if err := v.c.ShouldBindJSON(&params); err != nil {
		v.Err = err
		return v
	}

	v.IDs = params.IDs

	return v
}

// CheckUUIDParam parses the id URI parameter as a UUID, i.e. /:id/ which must be a valid UUID.
func (v *Validator) CheckUUIDParam() *Validator {
	if v.Err != nil {
		return v
	}

	var params UUIDParam
	if err := v.c.ShouldBindUri(&params); err != nil {
		v.Err = err
		return v
	}

	v.ID = params.ID

	return v
}

// Load user from /:id/ URI parameter.
func (v *Validator) LoadAuthUserFromID() *Validator {

	v.CheckUUIDParam()

	if v.Err != nil {
		return v
	}

	authUser, err := v.userDB.FindUserByID(v.c.Request.Context(), v.ID, false)

	if err != nil {
		v.Err = users.ErrUserDoesNotExist
	} else {
		v.User = authUser
	}

	return v
}
