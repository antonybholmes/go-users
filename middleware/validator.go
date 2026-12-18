package middleware

import (
	"errors"
	"net/mail"
	"uuid"

	sysdb "github.com/antonybholmes/go-sys/db"
	"github.com/antonybholmes/go-sys/log"
	"github.com/antonybholmes/go-users"
	"github.com/antonybholmes/go-users/token"
	"github.com/antonybholmes/go-web"
	"github.com/antonybholmes/go-web/middleware"
	webmiddleware "github.com/antonybholmes/go-web/middleware"
	webquery "github.com/antonybholmes/go-web/query"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
)

//
// Standardized data checkers for checking header and body contain
// the correct data for a route
//

type (
	Validator struct {
		//UserDB      users.UserDB
		Err         error
		c           *gin.Context
		Address     *mail.Address
		UserBodyReq *users.UserBodyReq
		AuthUser    *users.User
		Claims      *token.AuthUserJwtClaims
		Page        *sysdb.RecordPage
		//Timezone    *time.Location
		Location *web.Location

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

func NewValidator(c *gin.Context) *Validator {
	return &Validator{
		c: c,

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

func (v *Validator) CheckUsernameIsWellFormed() *Validator {
	v.ParseSignInRequestBody()

	if v.Err != nil {
		return v
	}

	//log.Debug().Msgf("check username well formed %s", validator.SignInBodyReq.Username)

	err := users.CheckUsername(v.UserBodyReq.Username)

	if err != nil {
		log.Debug().Msgf("check user name err %s", err)
		v.Err = err
	}

	return v
}

func (v *Validator) CheckEmailIsWellFormed() *Validator {

	v.ParseSignInRequestBody()

	if v.Err != nil {
		return v
	}

	address, err := mail.ParseAddress(v.UserBodyReq.Email)

	if err != nil {
		v.Err = err
	} else {
		v.Address = address
	}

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

func (v *Validator) CheckLocation() *Validator {

	if v.Err != nil {
		return v
	}

	location, err := webmiddleware.GetLocation(v.c)

	if err != nil {
		v.Err = err
	}

	v.Location = location

	return v
}

func (v *Validator) LoadAuthUserFromBodyID(userDB users.UserDB) *Validator {

	if v.Err != nil {
		return v
	}

	authUser, err := userDB.FindUserById(v.c.Request.Context(), v.UserBodyReq.ID)

	if err != nil {
		v.Err = users.ErrUserDoesNotExist
	} else {
		v.AuthUser = authUser
	}

	return v
}

func (v *Validator) LoadAuthUserFromEmail(userDB users.UserDB) *Validator {
	v.CheckEmailIsWellFormed()

	if v.Err != nil {
		return v
	}

	authUser, err := userDB.FindUserByEmail(v.c.Request.Context(), v.Address)

	if err != nil {
		v.Err = users.ErrUserDoesNotExist
	} else {
		v.AuthUser = authUser
	}

	return v

}

func (v *Validator) LoadAuthUserFromUsername(userDB users.UserDB) *Validator {
	v.ParseSignInRequestBody()

	if v.Err != nil {
		return v
	}

	authUser, err := userDB.FindUserByUsername(v.c.Request.Context(), v.UserBodyReq.Username)

	if err != nil {
		v.Err = users.ErrUserDoesNotExist
	} else {
		v.AuthUser = authUser
	}

	return v
}

// Loads the authenticated user from the session. This is
// a lesser used feature as most routes use LoadAuthUserFromToken instead
// since they use token based auth.
func (v *Validator) LoadAuthUserFromSession() *Validator {
	v.ParseSignInRequestBody()

	if v.Err != nil {
		return v
	}

	session := sessions.Default(v.c)

	sessionData, err := ReadSessionInfo(v.c, session)

	if err != nil {
		v.Err = errors.New("user not in session")
		v.CheckIsValidRefreshToken().CheckUsernameIsWellFormed()
	}

	v.AuthUser = sessionData.AuthUser

	return v
}

func (v *Validator) AuthUserIsLoaded() *Validator {
	if v.Err != nil {
		return v
	}

	if v.AuthUser == nil {
		v.Err = users.NewAccountError("no auth user")
	}

	return v
}

func (v *Validator) UserHasVerifiedEmailAddress() *Validator {
	v.AuthUserIsLoaded()

	if v.Err != nil {
		return v
	}

	if v.AuthUser.EmailVerifiedAt == nil {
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
		user, ok := v.c.Get(web.SessionUser)

		if !ok {
			v.Err = errors.New("no user in context")
			return v
		}

		v.Claims = user.(*token.AuthUserJwtClaims)

	}

	return v
}

// Extracts public id from token, checks user exists and calls success function.
// If claims argument is nil, function will search for claims automatically.
// If claims are supplied, this step is skipped. This is so this function can
// be nested in other call backs that may have already extracted the claims
// without having to repeat this part.
func (v *Validator) LoadAuthUserFromToken(userDB users.UserDB) *Validator {
	v.LoadTokenClaims()

	if v.Err != nil {
		return v
	}

	userId, err := uuid.Parse(v.Claims.Subject)

	if err != nil {
		v.Err = err
		return v
	}

	authUser, err := userDB.FindUserById(v.c.Request.Context(), userId)

	if err != nil {
		v.Err = users.ErrUserDoesNotExist
	} else {
		v.AuthUser = authUser
	}

	return v
}

func (v *Validator) LoadUserFromToken() *Validator {
	v.LoadTokenClaims()

	if v.Err != nil {
		return v
	}

	userId, err := uuid.Parse(v.Claims.Subject)

	if err != nil {
		v.Err = err
		return v
	}

	v.AuthUser = &users.User{ID: userId}

	return v
}

func (v *Validator) CheckIsValidRefreshToken() *Validator {
	v.LoadTokenClaims()

	if v.Err != nil {
		return v
	}

	if v.Claims.Type != token.TokenTypeRefresh {
		v.Err = middleware.NewTokenError("no refresh token")
	}

	return v

}

func (v *Validator) CheckIsValidAccessToken() *Validator {
	v.LoadTokenClaims()

	if v.Err != nil {
		return v
	}

	if v.Claims.Type != token.TokenTypeAccess {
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
func (v *Validator) LoadAuthUserFromID(userDB users.UserDB) *Validator {

	v.CheckUUIDParam()

	if v.Err != nil {
		return v
	}

	authUser, err := userDB.FindUserById(v.c.Request.Context(), v.ID)

	if err != nil {
		v.Err = users.ErrUserDoesNotExist
	} else {
		v.AuthUser = authUser
	}

	return v
}
