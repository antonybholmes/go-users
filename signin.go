package users

import (
	"uuid"

	"github.com/antonybholmes/go-web"
	webforms "github.com/antonybholmes/go-web/forms"
)

type (
	NewPasswordReq struct {
		Password    string `json:"password"`
		NewPassword string `json:"newPassword"`
	}

	ApiKeyLoginReq struct {
		Key string `json:"key"`
	}

	// When user is logging in, they may supply some or
	// all of these as part of the authentication process
	// depending on the authentication methods enabled.
	// Authentication of the API endpoint is also considered
	// as part of this process so even if you supply these fields,
	// the method may ignore/not update them. Typically admin
	// privileges are required to user info though users can
	// update some of their own info such as name.
	UserBodyReq struct {
		Email      *webforms.EmailAddress `json:"email" binding:"lowercase,email"`
		OTP        string                 `json:"otp"`
		PictureUrl *web.CustomURL         `json:"pictureUrl" binding:"omitempty,http_url,max=2048"`
		Password   string                 `json:"password" binding:"omitempty,min=16,printascii"`
		Timezone   string                 `json:"timezone" binding:"omitempty,timezone,max=128"`
		web.RedirectUrlReq
		NewPassword     string      `json:"newPassword" binding:"omitempty,min=16,printascii"`
		Name            string      `json:"name" binding:"omitempty,min=2,max=64"`
		Groups          []uuid.UUID `json:"groups"`
		ApiKey          uuid.UUID   `json:"apiKey"`
		ID              uuid.UUID   `json:"id"`
		EmailIsVerified bool        `json:"emailIsVerified"`
		StaySignedIn    bool        `json:"staySignedIn"`
	}

	SignupReq struct {
		web.RedirectUrlReq
		Email string `json:"email"`
		//Username  string `json:"username"`
		FirstName string `json:"firstName"`
		LastName  string `json:"lastName"`
		Password  string `json:"password"`
	}
)

func (user *SignupReq) String() string {
	//return fmt.Sprintf("%s:%s:%s", user.FirstName, user.Email, user.Password)
	return user.FirstName + web.Sep + user.Email + web.Sep + user.Password
}
