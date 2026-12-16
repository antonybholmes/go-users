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

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
)

//
// Standardized data checkers for checking header and body contain
// the correct data for a route
//

type (
	Validator struct {
		UserDB      users.UserDB
		Err         error
		c           *gin.Context
		Address     *mail.Address
		UserBodyReq *users.UserBodyReq
		AuthUser    *users.User
		Claims      *token.AuthUserJwtClaims
		Page        *sysdb.RecordPage
		IDs         []uuid.UUID
		ID          uuid.UUID
	}

	PageQueryParams struct {
		Page     int `form:"page,default=1" binding:"min=1"`
		PageSize int `form:"page_size,default=20" binding:"min=1,max=100"`
	}

	// We want to extract a list of UUIDs from the query/param string.
	UUIDListQuery struct {
		IDs []uuid.UUID `form:"ids,parser=encoding.TextUnmarshaler" collection_format:"csv" json:"ids"`
	}

	UUIDParam struct {
		ID uuid.UUID `uri:"id,parser=encoding.TextUnmarshaler" binding:"required"`
	}
)

func NewValidator(c *gin.Context, userDB users.UserDB) *Validator {
	return &Validator{
		c:      c,
		UserDB: userDB,
		Page:   sysdb.DefaultRecordPage,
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

func (v *Validator) LoadAuthUserFromId() *Validator {

	if v.Err != nil {
		return v
	}

	authUser, err := v.UserDB.FindUserById(v.c.Request.Context(), v.UserBodyReq.ID)

	if err != nil {
		v.Err = users.ErrUserDoesNotExist
	} else {
		v.AuthUser = authUser
	}

	return v
}

func (v *Validator) LoadAuthUserFromEmail() *Validator {
	v.CheckEmailIsWellFormed()

	if v.Err != nil {
		return v
	}

	authUser, err := v.UserDB.FindUserByEmail(v.c.Request.Context(), v.Address)

	if err != nil {
		v.Err = users.ErrUserDoesNotExist
	} else {
		v.AuthUser = authUser
	}

	return v

}

func (v *Validator) LoadAuthUserFromUsername() *Validator {
	v.ParseSignInRequestBody()

	if v.Err != nil {
		return v
	}

	authUser, err := v.UserDB.FindUserByUsername(v.c.Request.Context(), v.UserBodyReq.Username)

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

func (v *Validator) CheckAuthUserIsLoaded() *Validator {
	if v.Err != nil {
		return v
	}

	if v.AuthUser == nil {
		v.Err = users.NewAccountError("no auth user")
	}

	return v
}

func (v *Validator) CheckUserHasVerifiedEmailAddress() *Validator {
	v.CheckAuthUserIsLoaded()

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
func (v *Validator) LoadAuthUserFromToken() *Validator {
	v.LoadTokenClaims()

	if v.Err != nil {
		return v
	}

	userId, err := uuid.Parse(v.Claims.Subject)

	if err != nil {
		v.Err = err
		return v
	}

	authUser, err := v.UserDB.FindUserById(v.c.Request.Context(), userId)

	if err != nil {
		v.Err = users.ErrUserDoesNotExist
	} else {
		v.AuthUser = authUser
	}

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

	var params PageQueryParams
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

	var params UUIDListQuery
	if err := v.c.ShouldBindQuery(&params); err != nil {
		v.Err = err
		return v
	}

	v.IDs = params.IDs

	return v
}

func (v *Validator) CheckUUIDListBody() *Validator {
	if v.Err != nil {
		return v
	}

	var params UUIDListQuery
	if err := v.c.ShouldBindJSON(&params); err != nil {
		v.Err = err
		return v
	}

	v.IDs = params.IDs

	return v
}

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
