package users

import (
	"errors"
	"fmt"

	"github.com/antonybholmes/go-web"
	"github.com/gin-gonic/gin"
)

type (
	AccountError struct {
		s string
	}
)

var (
	ErrUserDoesNotExist            = NewAccountError("user does not exist")
	ErrPasswordsDoNotMatch         = NewAccountError("passwords do not match")
	ErrPasswordDoesNotMeetCriteria = NewAccountError("password does not meet criteria")
	ErrCouldNotUpdatePassword      = NewAccountError("could not update password")
	ErrUserIsNotAdmin              = NewAccountError("user is not an admin")
	ErrUserIsNotSuper              = NewAccountError("user is not a super user")
	ErrUserCannotLogin             = NewAccountError("user is not allowed to login")
	ErrInvalidSession              = NewAccountError("invalid session")
	ErrInvalidRoles                = NewAccountError("invalid roles")
	ErrInvalidPermissions          = NewAccountError("invalid permissions")
	ErrWrongTokenType              = NewAccountError("wrong token type")
	ErrEmailNotVerified            = NewAccountError("email not verified")
	ErrInvalidUsername             = NewAccountError("invalid username")
	ErrCreatingSession             = NewAccountError("error creating session")
)

func (e *AccountError) Error() string {
	return fmt.Sprintf("account error: %s", e.s)
}

func NewAccountError(s string) *AccountError {
	return &AccountError{s}
}

func NewUserNotFoundError(s string) *AccountError {
	return NewAccountError(fmt.Sprintf("%s not found", s))
}

func EmailNotVerifiedReq(c *gin.Context) {
	web.ForbiddenResp(c, ErrEmailNotVerified)
}

func UserDoesNotExistResp(c *gin.Context) {
	web.UnauthorizedResp(c, ErrUserDoesNotExist)
}

func UserNotAllowedToSignInErrorResp(c *gin.Context) {
	web.ForbiddenResp(c, ErrUserCannotLogin)
}

func InvalidUsernameReq(c *gin.Context) {
	web.UnauthorizedResp(c, ErrInvalidUsername)
}

func PasswordsDoNotMatchReq(c *gin.Context) {
	web.UnauthorizedResp(c, ErrPasswordsDoNotMatch)
}

func NotAdminResp(c *gin.Context) {
	web.ForbiddenResp(c, ErrUserIsNotAdmin)
}

func WrongTokenTypeReq(c *gin.Context) {
	web.ForbiddenResp(c, ErrWrongTokenType)
}

func TokenErrorResp(c *gin.Context) {
	web.ForbiddenResp(c, errors.New("token not generated"))
}
