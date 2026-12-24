package session

import (
	"encoding/json"
	"fmt"
	"time"
	"uuid"

	"github.com/antonybholmes/go-sys/log"
	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
)

type (
	SessionStore struct {
		opts sessions.Options
	}
)

func NewSessionStore(opts sessions.Options) *SessionStore {
	return &SessionStore{

		opts: opts,
	}
}

// var (
// 	instance *SessionStore
// 	once     sync.Once
// )

// func Init(name string, opts sessions.Options) {
// 	once.Do(func() {
// 		instance = &SessionStore{
// 			name: name,
// 			opts: opts,
// 		}
// 	})
// }

// // Get returns the initialized session store instance.
// // Panics if called before Init.
// func Instance() *SessionStore {
// 	if instance == nil {
// 		panic("session: Instance() called before Init()")
// 	}

// 	return instance
// }

// CreateSession creates a new session for the given user ID and stores it in the session store.
func (s *SessionStore) CreateSession(c *gin.Context, userID uuid.UUID) error {

	log.Info().Msgf("Creating session for user %v", userID)

	//csrfToken, err := web.GenerateCSRFToken()

	// if err != nil {
	// 	return "", fmt.Errorf("failed to generate CSRF token: %w", err)
	// }

	// log.Debug().Msgf("GenerateCSRFToken %s", csrfToken)

	sess := sessions.Default(c) // .Get(consts.SESSION_NAME, c)

	// set session options
	sess.Options(s.opts)

	//sess.Values[SESSION_PUBLICID] = authUser.PublicId
	//sess.Values[SESSION_ROLES] = roles //auth.MakeClaim(authUser.Roles)

	//sess.Set(web.SESSION_CSRF_TOKEN, csrfToken)

	session := SessionData{
		User:      userID,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Duration(s.opts.MaxAge) * time.Second),
	}

	// Storing as JSON
	data, err := json.Marshal(session)

	if err != nil {
		return err
	}

	sess.Set(SessionKey, data)

	if err = sess.Save(); err != nil {
		c.Error(err)
		return err
	}

	// csrfToken, err := middleware.CreateCSRFTokenCookie(c)

	// if err != nil {
	// 	//c.Error(err)
	// 	return "", err
	// }

	// Also send it to the client in a readable cookie
	// http.SetCookie(c.Writer, &http.Cookie{
	// 	Name:  consts.CSRF_COOKIE_NAME,
	// 	Value: csrfToken,
	// 	Path:  "/",
	// 	//Domain:   "ed.site.com", // or leave empty if called via ed.site.com
	// 	MaxAge:   MAX_AGE_ONE_YEAR_SECS, // 0 means until browser closes
	// 	Secure:   true,
	// 	HttpOnly: false, // must be readable from JS!
	// 	SameSite: http.SameSiteNoneMode,
	// })

	return nil
}

// Read the actual session info from the session store.
func (s *SessionStore) ReadSessionData(c *gin.Context) (*SessionData, error) {
	session := sessions.Default(c)

	log.Debug().Msgf("Reading session info for key %v", SessionKey)
	raw := session.Get(SessionKey)
	if raw == nil {
		return nil, fmt.Errorf("session not found for key %v", SessionKey)
	}

	var sessionInfo SessionData
	err := json.Unmarshal(raw.([]byte), &sessionInfo)
	if err != nil {
		return nil, err
	}

	log.Debug().Msgf("Session info read for user %v", sessionInfo)

	return &sessionInfo, nil
}

func (s *SessionStore) Delete(c *gin.Context) error {
	session := sessions.Default(c)
	session.Delete(SessionKey)
	if err := session.Save(); err != nil {
		c.Error(err)
		return err
	}
	return nil
}
