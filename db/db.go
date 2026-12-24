package db

import (
	"context"
	"fmt"
	"sync"
	"time"
	"uuid"

	sysdb "github.com/antonybholmes/go-sys/db"
	"github.com/antonybholmes/go-sys/log"
	"github.com/antonybholmes/go-users"

	usercache "github.com/antonybholmes/go-users/cache/user"
	"github.com/antonybholmes/go-users/client"
	"github.com/antonybholmes/go-web"
	webforms "github.com/antonybholmes/go-web/forms"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type (
	// UserDB struct {
	// 	Pool *pgxpool.Pool
	// 	//ctx  context.Context
	// }

	UserSearchResults struct {
		Stats *sysdb.RecordStats `json:"stats"`
		Users []*users.User      `json:"users"`
	}

	// So we can deal with both pgx.Row and pgx.Rows
	RowScan interface {
		Scan(dest ...any) error
	}
)

const (

	// postgres version
	SelectUsersSql = `SELECT 
			id,
			name,
			email,
			picture_url,
			is_locked,
			password,
			email_verified_at,
			created_at,
			updated_at
		FROM users`

	UsersSql = SelectUsersSql + ` ORDER BY name, email LIMIT @limit OFFSET @offset`

	FindUserByIdSql = SelectUsersSql + ` WHERE id = @id::uuid`

	FindUserByEmailSql = SelectUsersSql + ` WHERE email = @email`

	FindUserByApiKeySql = `SELECT 
			u.id,
			u.name,
			u.email,
			u.picture_url,
			u.is_locked,
			u.password,
			u.email_verified_at,
			u.created_at,
			u.updated_at
		FROM api_keys
		JOIN users u ON api_keys.user_id = u.id
		WHERE api_key = @api_key::uuid`

	UserApiKeysSql = `SELECT 
			id, 
			api_key
		FROM api_keys
		WHERE user_id = @id::uuid
		ORDER BY api_key`

	// UserPublicKeysSql = `SELECT
	// 	id,
	// 	name,
	// 	key
	// 	FROM public_keys
	// 	WHERE user_id = @id::uuid
	// 	ORDER BY name, key`

	// RolesSql = `SELECT
	// 		id,
	// 		name,
	// 		description
	// 	FROM roles
	// 	ORDER BY rbac.roles.name`

	UserAccessControlSQL = `SELECT DISTINCT
			g.id as group_id,
			g.name as group,
			r.id as role_id,
			r.name as role,
			p.id as permission_id,
			p.name as permission
		FROM users u
		JOIN rbac.user_groups ug ON u.id = ug.user_id
		JOIN rbac.group_roles gr ON ug.group_id = gr.group_id
		JOIN rbac.role_permissions rp ON gr.role_id = rp.role_id
		JOIN rbac.groups g ON gr.group_id = g.id
		JOIN rbac.roles r ON rp.role_id = r.id
		JOIN rbac.permissions p ON rp.permission_id = p.id
		WHERE u.id = @id::uuid
		ORDER BY g.name, r.name, p.name`

	AccessControlSQL = `SELECT DISTINCT
			g.id as group_id,
			g.name as group,
			r.id as role_id,
			r.name as role,
			p.id as permission_id,
			p.name as permission
		FROM rbac.groups g
		JOIN rbac.group_roles gr ON g.id = gr.group_id
		JOIN rbac.role_permissions rp ON gr.role_id = rp.role_id
		JOIN rbac.roles r ON rp.role_id = r.id
		JOIN rbac.permissions p ON rp.permission_id = p.id
		ORDER BY g.name, r.name, p.name`

	// UserPermissionsSql = `SELECT DISTINCT
	// 		p.id as permission_id,
	// 		p.name as permission
	// 	FROM users u
	// 	JOIN rbac.user_groups ug ON u.id = ug.user_id
	// 	JOIN rbac.group_roles gr ON ug.group_id = gr.group_id
	// 	JOIN rbac.role_permissions rp ON gr.role_id = rp.role_id
	// 	JOIN rbac.permissions p ON rp.permission_id = p.id
	// 	WHERE u.id = @id::uuid
	// 	ORDER BY p.name`

	GroupsSql = `SELECT DISTINCT
			g.id as group_id,
			g.name as group,
			r.id as role_id,
			r.name as role,
			p.id as permission_id,
			p.name as permission
		FROM rbac.groups g
		JOIN rbac.group_roles gr ON g.id = gr.group_id
		JOIN rbac.role_permissions rp ON gr.role_id = rp.role_id
		JOIN rbac.roles r ON rp.role_id = r.id
		JOIN rbac.permissions p ON rp.permission_id = p.id
		ORDER BY g.name, r.name, p.name`

	// We use null checks on the location fields to avoid overwriting existing values with empty strings
	InsertOrUpdateUserSql = `INSERT INTO users (
			email,
			name,
			picture_url,
			email_verified_at
		) 
		VALUES (
			@email,
			@name,
			@picture_url,
			@email_verified_at
		) 
		ON CONFLICT (email) DO UPDATE SET
			name = EXCLUDED.name,
			picture_url = EXCLUDED.picture_url,
			email_verified_at = EXCLUDED.email_verified_at,
			updated_at = now()
		RETURNING
			id,
			name,
			email,
			picture_url,
			is_locked,
			password,
			email_verified_at,
			created_at,
			updated_at,
			(created_at = updated_at) AS is_new_user`

	InsertLoginSql = `INSERT INTO logins (
			user_id,
			client_ip,
			user_agent,
			region,
			city,
			country,
			timezone,
			latitude,
			longitude
		) 
		VALUES(
			@user_id,
			@client_ip,
			@user_agent,
			@region,
			@city,
			@country,
			@timezone,
			@latitude,
			@longitude
		)`

	// LogoutSql updates the most recent login record for the given user to set the logged_out_at timestamp.
	LogoutSql = `UPDATE logins 
		SET 
			logout_at = now(),
			logout_reason = @logout_reason,
			updated_at = now()
		WHERE id = (
			SELECT id FROM logins 
			WHERE user_id = @id::uuid AND 
			logout_at IS NULL
			ORDER BY created_at DESC LIMIT 1
		)`

	LoginHistorySql = `SELECT
			id,
			client_ip,
			user_agent,
			region,
			city,
			country,
			timezone,
			latitude,
			longitude,
			created_at,
			updated_at
		FROM logins 
		WHERE user_id = @id::uuid 
		ORDER BY created_at DESC LIMIT @limit`

	DeleteUserGroupsSql = "DELETE FROM rbac.user_groups WHERE user_id = @id::uuid"

	InsertUserGroupSql = `INSERT INTO rbac.user_groups (user_id, group_id) 
		VALUES(@user_id, @group_id) 
		ON CONFLICT DO NOTHING`

	InsertApiKeySql = `INSERT INTO api_keys (user_id, api_key) 
		VALUES(@user_id, @api_key) ON CONFLICT DO NOTHING`

	SetEmailVerifiedSql = `UPDATE 
		users SET 
			email_verified_at = now() 
		WHERE 
			id = @id::uuid
		RETURNING 
			email_verified_at`

	SetPasswordSql = `UPDATE users SET password = @password WHERE id = @id::uuid`

	SetInfoSql = `UPDATE users SET 
		name = @name 
		WHERE id = @id::uuid
		RETURNING
			id,
			name,
			email,
			picture_url,
			is_locked,
			password,
			email_verified_at,
			created_at,
			updated_at`

	SetEmailSql      = `UPDATE users SET email = @email WHERE id = @id::uuid`
	SetPictureUrlSql = `UPDATE users SET picture_url = @picture_url WHERE id = @id::uuid`

	DeleteUserSql = `DELETE FROM users WHERE id = @id::uuid`

	CountUsersSql = `SELECT COUNT(id) FROM users`

	FindRoleByIDSql = `SELECT 
			rbac.roles.id, 
			rbac.roles.name,
			rbac.roles.description 
		FROM rbac.roles 
		WHERE rbac.roles.id = @id::uuid`

	FindRoleByNameSql = `SELECT 
			rbac.roles.id,
			rbac.roles.name,
			rbac.roles.description
		FROM rbac.roles
		WHERE rbac.roles.name = @name`

	// GroupsSql = `SELECT
	// 		rbac.groups.id,
	// 		rbac.groups.name,
	// 		rbac.groups.description
	// 	FROM rbac.groups
	// 	ORDER BY rbac.groups.name`

	FindGroupByIDSql = `SELECT 
			rbac.groups.id,
			rbac.groups.name,
			rbac.groups.description
		FROM rbac.groups
		WHERE rbac.groups.id = @id::uuid`

	FindGroupByNameSql = `SELECT 
			rbac.groups.id,
			rbac.groups.name,
			rbac.groups.description
		FROM rbac.groups
		WHERE rbac.groups.name = @name`

	InsertAuthProviderSql = `INSERT INTO auth_providers (name) 
		VALUES(@name) 
		ON CONFLICT DO NOTHING`

	FindAuthProviderByNameSql = `SELECT id, name FROM auth_providers WHERE name = @name`

	InsertUserAuthProviderSql = `INSERT INTO user_auth_providers (user_id, auth_provider_id) 
		VALUES(@user_id, @auth_provider_id) 
		ON CONFLICT DO NOTHING`

	UpdateUserAuthProviderSql = `UPDATE 
			user_auth_providers SET updated_at = now()
		WHERE 
			user_id = @user_id AND 
			auth_provider_id = @auth_provider_id`

	UserAuthProvidersSql = `SELECT
			ap.id as id,
			ap.name as name
		FROM user_auth_providers uap
		JOIN auth_providers ap ON uap.auth_provider_id = ap.id
		WHERE uap.user_id = @id::uuid`
)

var (
	pool *pgxpool.Pool
	once sync.Once
)

// Init initializes the user database with the given pgxpool.Pool.
// It must be called before using any other functions in this package.
func Init(p *pgxpool.Pool) {
	if p == nil {
		log.Fatal().Msg("userdb: Init called with nil pgxpool.Pool")
	}

	once.Do(func() {
		pool = p
	})
}

// func NewUserDB(pool *pgxpool.Pool) (*UserDB, error) {
// 	return &UserDB{
// 		Pool: pool,
// 	}, nil
// }

// AdminUserList retrieves a paginated list of all users for admin purposes.
func AdminUserList(ctx context.Context,
	loginHistory int,
	page *sysdb.RecordPage) (*UserSearchResults, error) {

	var n int
	ul := make([]*users.User, 0, page.PageSize)

	txRun := sysdb.NewTxRun(pool).ReadOnly(true)

	if err := txRun.Run(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, CountUsersSql).Scan(&n); err != nil {
			return err
		}

		rows, err := tx.Query(ctx,
			UsersSql,
			pgx.NamedArgs{"limit": page.PageSize, "offset": (page.Page - 1) * page.PageSize})

		if err != nil {
			return err
		}

		defer rows.Close()

		for rows.Next() {
			// need to initialize slices here to avoid nil
			user := &users.User{}

			if err := scanUser(rows, user); err != nil {
				log.Debug().Msgf("users err %s", err)
				return err
			}

			// if err := rows.Scan(&authUser.ID,
			// 	&authUser.Name,
			// 	&authUser.Email,
			// 	&authUser.PictureUrl,
			// 	&authUser.IsLocked,
			// 	&authUser.HashedPassword,
			// 	&authUser.EmailVerifiedAt,
			// 	&authUser.CreatedAt,
			// 	&authUser.UpdatedAt); err != nil {
			// 	log.Debug().Msgf("users err %s", err)
			// 	return err
			// }

			ul = append(ul, user)
		}

		// Move this to separate loop because tx doesn't like multiple
		// nested queries, so we complete the rows query above, then
		// run separate ones to add groups etc.
		for _, user := range ul {

			// For admin user mode, add access control information to the user
			// For regular users we do not and instead they must separately
			// request access control information if needed
			if err = AddAccessControlToUserTx(ctx, tx, true, user); err != nil {
				return err
			}

			if err := AddLoginHistoryToUserTx(ctx, tx, loginHistory, true, user); err != nil {
				return err
			}
		}

		return nil
	}); err != nil {
		return nil, err
	}

	stats := sysdb.NewRecordStats(n, page.PageSize)

	results := NewUserSearchResults(ul, stats)

	return results, nil
}

func DeleteUser(ctx context.Context, id uuid.UUID) error {

	user := &users.User{ID: id}

	txRun := sysdb.NewTxRun(pool)

	return txRun.Run(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := FindUserByIDTx(ctx, tx, user); err != nil {
			return err
		}

		if users.UserIsSuper(user.AccessControl) {
			return users.NewAccountError("cannot delete admin account")
		}

		_, err := tx.Exec(ctx, DeleteUserSql, pgx.NamedArgs{"id": id})

		return err
	})
}

func FindUserByEmail(ctx context.Context, email *webforms.EmailAddress, admin bool) (*users.User, error) {
	if email == nil || email.Address == "" {
		return nil, users.NewAccountError("email is empty")
	}

	user := &users.User{}

	txRun := sysdb.NewTxRun(pool).ReadOnly(true)

	if err := txRun.Run(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := FindUserTx(ctx,
			tx,
			FindUserByEmailSql,
			pgx.NamedArgs{"email": email},

			user); err != nil {
			return err
		}

		return AddAccessControlToUserTx(ctx, tx, admin, user)
	}); err != nil {
		return nil, err
	}

	return user, nil
}

func FindUserByApiKey(ctx context.Context, key uuid.UUID, admin bool) (*users.User, error) {

	user := &users.User{}

	txRun := sysdb.NewTxRun(pool).ReadOnly(true)

	if err := txRun.Run(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := FindUserTx(ctx,
			tx,
			FindUserByApiKeySql,
			pgx.NamedArgs{"api_key": key},
			user); err != nil {
			return err
		}

		return AddAccessControlToUserTx(ctx, tx, admin, user)
	}); err != nil {
		return nil, err
	}

	return user, nil
}

// func  FindUserByUsername(ctx context.Context, username string) (*User, error) {
// 	if username == "" {
// 		return nil, NewAccountError("username is empty")
// 	}

// 	if strings.Contains(username, "@") {
// 		email, err := mail.ParseAddress(username)

// 		if err != nil {
// 			return nil, err
// 		}

// 		return FindUserByEmail(ctx, email)
// 	}

// 	err := CheckUsername(username)

// 	if err != nil {
// 		return nil, err
// 	}

// 	return findUser(ctx,
// 		FindUserByUsernameSql,
// 		pgx.NamedArgs{"username": username})
// }

func FindUserByID(ctx context.Context, id uuid.UUID, admin bool) (*users.User, error) {
	user := &users.User{ID: id}

	txRun := sysdb.NewTxRun(pool).ReadOnly(true)

	if err := txRun.Run(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := FindUserByIDTx(ctx, tx, user); err != nil {
			return err
		}

		return AddAccessControlToUserTx(ctx, tx, admin, user)
	}); err != nil {
		return nil, err
	}

	return user, nil
}

func FindUserByIDTx(ctx context.Context,
	tx pgx.Tx,
	user *users.User) error {
	return FindUserTx(ctx,
		tx,
		FindUserByIdSql,
		pgx.NamedArgs{"id": user.ID},

		user)
}

// Helper function used by various FindUser methods. Converts a db row to an AuthUser
func FindUserTx(ctx context.Context,
	tx pgx.Tx,
	sql string,
	sqlParams pgx.NamedArgs,
	user *users.User) error {

	// if err := tx.QueryRow(ctx, sql, sqlParams).Scan(&user.ID,
	// 	&user.Name,
	// 	&user.Email,
	// 	&user.PictureUrl,
	// 	&user.IsLocked,
	// 	&user.HashedPassword,
	// 	&user.EmailVerifiedAt,
	// 	&user.CreatedAt,
	// 	&user.UpdatedAt); err != nil {
	// 	return err
	// }

	if err := scanUser(tx.QueryRow(ctx, sql, sqlParams), user); err != nil {
		return err
	}

	// a single user doesnt need admin-level info, so we pass false for the admin flag.
	// if err := AddAccessControlToUserTx(ctx, tx, admin, user); err != nil {
	// 	return err
	// }

	// if err := addLoginHistoryToUserTx(ctx, tx, loginHistory, admin, user); err != nil {
	// 	return err
	// }

	return nil
}

// Helper function to add groups, auth providers, and API keys to a user.
// If omitIds is true, the function will skip adding UUIDs to fields to
// reduce the amount of sensitive information included and reduce the
// amount of JSON data included when serializing the user. For example
// admins probably want all the info, regular users do not.
// func  addToUserTx(ctx context.Context,
// 	tx pgx.Tx,
// 	loginHistory int,
// 	admin bool,
// 	user *User) error {

// 	if err := addGroupsToUserTx(ctx, tx, admin, user); err != nil {
// 		return err
// 	}

// 	if err := addAuthProvidersToUserTx(ctx, tx, admin, user); err != nil {
// 		return err
// 	}

// 	// err = AddApiKeysToUser(ctx, tx, authUser)
// 	// if err != nil {
// 	// 	return err
// 	// }

// 	return nil
// }

func AddAuthProvidersToUserTx(ctx context.Context, tx pgx.Tx, admin bool, user *users.User) error {
	rows, err := tx.Query(ctx, UserAuthProvidersSql, pgx.NamedArgs{"id": user.ID})

	if err != nil {
		return users.NewAccountError("user auth providers not found: " + err.Error())
	}

	defer rows.Close()

	var providerID uuid.UUID
	user.Providers = make([]*users.AuthProvider, 0, 10)

	for rows.Next() {
		provider := &users.AuthProvider{}

		if err := rows.Scan(
			&providerID,
			&provider.Name); err != nil {
			return fmt.Errorf("user auth providers not found: %v", err)
		}

		if admin {
			provider.ID = providerID
		}

		user.Providers = append(user.Providers, provider)
	}

	log.Debug().Msgf("added auth providers to user %s, count %d", user.ID, len(user.Providers))

	return nil
}

// func  addApiKeysToUserTx(ctx context.Context, tx pgx.Tx, user *User) error {

// 	rows, err := tx.Query(ctx, UserApiKeysSql, pgx.NamedArgs{"id": user.ID})

// 	if err != nil {
// 		return errors.New("user api keys not found")
// 	}

// 	defer rows.Close()

// 	user.ApiKeys = make([]uuid.UUID, 0, 10)

// 	var id string
// 	var key uuid.UUID

// 	for rows.Next() {

// 		err := rows.Scan(&id, &key)

// 		if err != nil {
// 			return err
// 		}
// 		user.ApiKeys = append(user.ApiKeys, key)
// 	}

// 	return nil
// }

func AddAccessControlToUser(ctx context.Context, admin bool, user *users.User) error {
	txRun := sysdb.NewTxRun(pool).ReadOnly(true)

	if err := txRun.Run(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return AddAccessControlToUserTx(ctx, tx, admin, user)
	}); err != nil {
		return err
	}

	return nil
}

// Add access control information to a user within a transaction.
func AddAccessControlToUserTx(ctx context.Context,
	tx pgx.Tx,
	admin bool,
	user *users.User) error {

	ac, err := userAccessControlTx(ctx,
		tx,
		admin,
		user)

	if err != nil {
		return err
	}

	user.AccessControl = ac

	return nil
}

// Get the groups for a specific user by their user ID.
// This includes the roles and permissions associated with each group.
// func  addPermissionsToUserTx(ctx context.Context,
// 	tx pgx.Tx,
// 	omitIds bool,
// 	user *User) error {

// 	rows, err := tx.Query(ctx, UserPermissionsSql, pgx.NamedArgs{"id": user.ID})

// 	if err != nil {
// 		return fmt.Errorf("user roles not found")
// 	}

// 	defer rows.Close()

// 	var permissionID uuid.UUID

// 	for rows.Next() {
// 		permission := &RBACPermission{}

// 		if err := rows.Scan(&permissionID, &permission.Name); err != nil {
// 			return fmt.Errorf("user roles not found: %v", err)
// 		}

// 		if !omitIds {
// 			permission.ID = permissionID
// 		}

// 		user.Permissions = append(user.Permissions, permission)
// 	}

// 	return nil
// }

func AddLoginHistoryToUser(ctx context.Context, history int, admin bool, user *users.User) error {
	txRun := sysdb.NewTxRun(pool).ReadOnly(true)

	if err := txRun.Run(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return AddLoginHistoryToUserTx(ctx, tx, history, admin, user)
	}); err != nil {
		return err
	}

	return nil
}

func AddLoginHistoryToUserTx(ctx context.Context,
	tx pgx.Tx,
	history int,
	admin bool,
	user *users.User) error {

	logins, err := LoginHistoryTx(ctx, tx, user.ID, history, admin)
	if err != nil {
		return err
	}

	user.Logins = logins

	return nil
}

func LoginHistory(ctx context.Context,
	userID uuid.UUID,
	history int,
	admin bool) ([]*client.ClientInfo, error) {

	txRun := sysdb.NewTxRun(pool).ReadOnly(true)

	var logins []*client.ClientInfo
	if err := txRun.Run(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		logins, err = LoginHistoryTx(ctx, tx, userID, history, admin)
		return err
	}); err != nil {
		return nil, err
	}

	return logins, nil
}

func LoginHistoryTx(ctx context.Context,
	tx pgx.Tx,
	userID uuid.UUID,
	history int,
	admin bool) ([]*client.ClientInfo, error) {

	if history <= 0 {
		return nil, fmt.Errorf("invalid login history length: %d", history)
	}

	rows, err := tx.Query(ctx,
		LoginHistorySql,
		pgx.NamedArgs{"id": userID, "limit": history})
	if err != nil {
		return nil, fmt.Errorf("last login not found: %v", err)
	}

	defer rows.Close()

	logins := make([]*client.ClientInfo, 0, history)

	var id uuid.UUID
	// Collect the client info from the rows
	for rows.Next() {
		clientInfo := &client.ClientInfo{}
		if err := rows.Scan(
			&id,
			&clientInfo.ClientIP,
			&clientInfo.UserAgent,
			&clientInfo.Region,
			&clientInfo.City,
			&clientInfo.Country,
			&clientInfo.Timezone,
			&clientInfo.Latitude,
			&clientInfo.Longitude,
			&clientInfo.CreatedAt,
			&clientInfo.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("last login not found: %v", err)
		}

		if admin {
			clientInfo.ID = id
		}

		logins = append(logins, clientInfo)
	}

	return logins, nil
}

func UserAccessControl(ctx context.Context, admin bool, user *users.User) (*users.AccessControl, error) {
	if user == nil {
		return nil, fmt.Errorf("user is nil")
	}

	if user.AccessControl != nil {
		return user.AccessControl, nil
	}

	var ac *users.AccessControl

	txRun := sysdb.NewTxRun(pool).ReadOnly(true)

	if err := txRun.Run(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		ac, err = userAccessControlTx(ctx, tx, admin, user)
		return err
	}); err != nil {
		return nil, err
	}

	return ac, nil
}

func AdminAccessControl(ctx context.Context) (*users.AccessControl, error) {
	var ac *users.AccessControl

	txRun := sysdb.NewTxRun(pool).ReadOnly(true)

	if err := txRun.Run(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		ac, err = adminAccessControlTx(ctx, tx)
		return err
	}); err != nil {
		return nil, err
	}

	return ac, nil
}

func userAccessControlTx(ctx context.Context,
	tx pgx.Tx,
	admin bool,
	user *users.User) (*users.AccessControl, error) {
	if user == nil {
		return nil, fmt.Errorf("user is nil")
	}

	if user.AccessControl != nil {
		return user.AccessControl, nil
	}

	return accessControlTx(ctx, tx, UserAccessControlSQL, pgx.NamedArgs{"id": user.ID}, admin)
}

func adminAccessControlTx(ctx context.Context,
	tx pgx.Tx) (*users.AccessControl, error) {
	return accessControlTx(ctx, tx, AccessControlSQL, pgx.NamedArgs{}, true)
}

// accessControlTx retrieves the access control information for a user within a transaction context.
// This is the list of groups, roles, and permissions associated with the user.
// If the user has already loaded access control information, it will be returned directly so
// that we don't have to query the database again.
func accessControlTx(ctx context.Context,
	tx pgx.Tx,
	sql string,
	args pgx.NamedArgs,
	admin bool) (*users.AccessControl, error) {

	rows, err := tx.Query(ctx, sql, args)

	if err != nil {
		return nil, fmt.Errorf("user roles not found")
	}

	defer rows.Close()

	var groupID uuid.UUID
	var group string
	var roleID uuid.UUID
	var role string
	var permissionID uuid.UUID
	var permission string

	ac := &users.AccessControl{
		Groups:      make([]*users.RBACGroup, 0, 10),
		Roles:       make([]*users.RBACRole, 0, 10),
		Permissions: make([]*users.RBACPermission, 0, 10),
	}

	groupMap := make(map[uuid.UUID]*users.RBACGroup)
	roleMap := make(map[uuid.UUID]*users.RBACRole)
	permissionMap := make(map[uuid.UUID]*users.RBACPermission)

	for rows.Next() {
		if err := rows.Scan(
			&groupID,
			&group,
			&roleID,
			&role,
			&permissionID,
			&permission); err != nil {
			return nil, fmt.Errorf("user roles not found: %v", err)
		}

		if _, ok := groupMap[groupID]; !ok {
			group := &users.RBACGroup{Name: group} //, Roles: make([]*RBACRole, 0, 10)}
			if admin {
				group.ID = groupID
			}
			groupMap[groupID] = group
			ac.Groups = append(ac.Groups, group)
		}

		if _, ok := roleMap[roleID]; !ok {
			role := &users.RBACRole{Name: role} //Permissions: make([]*RBACPermission, 0, 10)}
			if admin {
				role.ID = roleID
			}
			roleMap[roleID] = role
			ac.Roles = append(ac.Roles, role)
		}

		if _, ok := permissionMap[permissionID]; !ok {
			permission := &users.RBACPermission{Name: permission}
			if admin {
				permission.ID = permissionID
			}
			permissionMap[permissionID] = permission
			ac.Permissions = append(ac.Permissions, permission)
		}

		// We could nest roles within groups and permissions within roles here if needed
		// but it seems better to keep them flat

		//groupMap[groupID].Roles = append(groupMap[groupID].Roles, roleMap[roleID])
		//roleMap[roleID].Permissions = append(roleMap[roleID].Permissions, permissionMap[permissionID])
	}

	return ac, nil
}

// func  Roles(ctx context.Context) ([]*users.RBACRole, error) {

// 	rows, err := pool.Query(ctx, RolesSql)

// 	if err != nil {
// 		return nil, err
// 	}

// 	defer rows.Close()

// 	var roles []*RBACRole

// 	for rows.Next() {
// 		var role users.RBACRole
// 		err := rows.Scan(&role.ID,
// 			&role.Name,
// 			&role.Description)

// 		if err != nil {
// 			return nil, err
// 		}

// 		roles = append(roles, &role)
// 	}

// 	return roles, nil
// }

func FindRoleByName(ctx context.Context, name string) (*users.RBACRole, error) {

	var role users.RBACRole

	if err := pool.QueryRow(ctx,
		FindRoleByNameSql,
		pgx.NamedArgs{"name": name}).Scan(&role.ID,
		&role.Name,
		&role.Description); err != nil {
		return nil, users.NewAccountError(name + " role not found")
	}

	return &role, nil
}

func FindRoleByID(ctx context.Context, id uuid.UUID) (*users.RBACRole, error) {

	var role users.RBACRole

	if err := pool.QueryRow(ctx,
		FindRoleByIDSql,
		pgx.NamedArgs{"id": id}).Scan(&role.ID,
		&role.Name,
		&role.Description); err != nil {
		return nil, users.NewAccountError(fmt.Sprintf("%s role not found: %v", id, err))
	}

	return &role, nil
}

// FindGroupByName finds group by public id or name
func FindGroupByID(ctx context.Context, id uuid.UUID) (*users.RBACGroup, error) {

	group := &users.RBACGroup{}

	if err := pool.QueryRow(ctx,
		FindGroupByIDSql,
		pgx.NamedArgs{"id": id}).Scan(&group.ID,
		&group.Name,
		&group.Description); err != nil {
		return nil, users.NewAccountError(fmt.Sprintf("%s group not found: %v", id, err))
	}

	return group, nil
}

func FindGroupByNameTx(ctx context.Context, tx pgx.Tx, name string) (*users.RBACGroup, error) {

	group := &users.RBACGroup{}

	if err := tx.QueryRow(ctx,
		FindGroupByNameSql,
		pgx.NamedArgs{"name": name}).Scan(&group.ID,
		&group.Name,
		&group.Description); err != nil {
		return nil, users.NewAccountError(fmt.Sprintf("%s group not found: %v", name, err))
	}

	return group, nil
}

// set that the email is verified by updating the verification timestamp
// to something other than epoch date
func SetEmailIsVerified(ctx context.Context, user *users.User) (*time.Time, error) {
	var emailVerifiedAt *time.Time = nil

	if err := pool.QueryRow(ctx,
		SetEmailVerifiedSql,
		pgx.NamedArgs{"id": user.ID}).Scan(&emailVerifiedAt); err != nil {
		return nil, users.NewAccountError(fmt.Sprintf("could not verify email address for user %s: %v", user.ID, err))
	}

	user.EmailVerifiedAt = emailVerifiedAt

	return emailVerifiedAt, nil
}

// func  SetUsername(ctx context.Context, user *User, username string, adminMode bool) (string, error) {
// 	if !adminMode && user.IsLocked {
// 		return "", NewAccountError("account is locked and cannot be edited")
// 	}

// 	_, err := pool.Exec(ctx, SetUsernameSql, pgx.NamedArgs{"username": username, "id": user.ID})

// 	if err != nil {
// 		return "", NewAccountError("could not update username")
// 	}

// 	user.Username = username

// 	return username, err
// }

func SetPassword(ctx context.Context,
	user *users.User,
	password string,
	adminMode bool) (string, error) {
	if !adminMode && user.IsLocked {
		return "", users.NewAccountError("account is locked and cannot be edited")
	}

	var err error

	err = users.CheckPassword(password)

	if err != nil {
		return "", err
	}

	// empty passwords are treated as no password set
	// and will require auth via some other method (e.g., OAuth, SSO)
	hash := ""

	if password != "" {
		hash = users.HashPassword(password)
	}

	_, err = pool.Exec(ctx, SetPasswordSql, pgx.NamedArgs{"password": hash, "id": user.ID})

	if err != nil {
		return "", users.NewAccountError("could not update password")
	}

	user.HashedPassword = hash

	return hash, err
}

func SetUserInfo(ctx context.Context,
	user *users.User,
	name string,
	adminMode bool) error {

	if !adminMode {
		if user.IsLocked {
			return users.NewAccountError("account is locked and cannot be edited")
		}

		if err := users.CheckName(name); err != nil {
			return err
		}
	}

	if _, err := pool.Exec(ctx,
		SetInfoSql,
		pgx.NamedArgs{
			"name": name,
			"id":   user.ID}); err != nil {
		return users.NewAccountError("could not update user info")
	}

	return nil
}

func SetEmailAddress(ctx context.Context,
	user *users.User,
	address *webforms.EmailAddress,
	adminMode bool) error {

	if !adminMode && user.IsLocked {
		return users.NewAccountError("account is locked and cannot be edited")
	}

	if _, err := pool.Exec(ctx, SetEmailSql, pgx.NamedArgs{"email": address, "id": user.ID}); err != nil {
		return users.NewAccountError("could not update email address")
	}

	return nil
}

func SetPictureUrl(ctx context.Context,
	user *users.User,
	pictureUrl *web.CustomURL,
	adminMode bool) error {

	if !adminMode && user.IsLocked {
		return users.NewAccountError("account is locked and cannot be edited")
	}

	if _, err := pool.Exec(ctx, SetPictureUrlSql, pgx.NamedArgs{"picture_url": pictureUrl, "id": user.ID}); err != nil {
		return users.NewAccountError("could not update picture URL")
	}

	return nil
}

func SetUserGroups(ctx context.Context,
	user *users.User,
	groups []uuid.UUID,
	adminMode bool) error {

	txRun := sysdb.NewTxRun(pool)

	if err := txRun.Run(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return setUserGroupsTx(ctx, tx, user, groups, adminMode)
	}); err != nil {
		return err
	}

	return nil
}

func setUserGroupsTx(ctx context.Context,
	tx pgx.Tx,
	user *users.User,
	groupIDs []uuid.UUID,
	adminMode bool) error {
	if !adminMode && user.IsLocked {
		return users.NewAccountError("account is locked and cannot be edited")
	}

	// remove existing roles,
	if _, err := tx.Exec(ctx, DeleteUserGroupsSql, pgx.NamedArgs{"id": user.ID}); err != nil {
		return err
	}

	for _, group := range groupIDs {
		if err := setUserGroupTx(ctx, tx, user, group, adminMode); err != nil {
			return users.NewAccountError(fmt.Sprintf("could not add user to group %s: %v", group, err))
		}
	}

	usercache.Delete(ctx, user.ID)

	return nil
}

// setUserGroupTx adds a user to a specific group in the database.
// It checks if the user is locked and returns an error if the operation is not allowed.
func setUserGroupTx(ctx context.Context,
	tx pgx.Tx,
	user *users.User,
	groupID uuid.UUID,
	adminMode bool) error {
	if !adminMode && user.IsLocked {
		return users.NewAccountError("account is locked and cannot be edited")
	}

	if _, err := tx.Exec(ctx, InsertUserGroupSql, pgx.NamedArgs{"user_id": user.ID, "group_id": groupID}); err != nil {
		return users.NewAccountError(fmt.Sprintf("could not add user to group: %v", err))
	}

	return nil
}

func CreateApiKeyForUserTx(ctx context.Context,
	tx pgx.Tx,
	user *users.User, adminMode bool) error {
	if !adminMode && user.IsLocked {
		return users.NewAccountError("account is locked and cannot be edited")
	}

	uuid := uuid.NewV7()

	if _, err := tx.Exec(ctx,
		InsertApiKeySql,
		pgx.NamedArgs{"user_id": user.ID, "api_key": uuid}); err != nil {
		return users.NewAccountError(fmt.Sprintf("could not create API key: %v", err))
	}

	return nil
}

// func (pgdb *pgdb) SetOtp(userId string, otp string) error {
// 	_, err := setOtpStmt.Exec(ctx,otp, userId)

// 	return err
// }

func CreateUserFromSignup(ctx context.Context,
	user *users.UserBodyReq,
	location *client.ClientInfo,
) (*users.User, error) {

	// The default username is email address unless a username is provided
	// userName := email.Address

	// if user.Username != "" {
	// 	userName = user.Username
	// }

	// assume email is not verified
	return CreateUser(ctx,
		user.Email,
		user.Name,
		user.PictureUrl,
		false,
		"edb",
		location,
		false)
}

// Gets the user info from the database and auto creates user if
// user does not exist since we Auth0 has authenticated them
func CreateUserFromOAuth2(ctx context.Context,
	email *webforms.EmailAddress,
	name string,
	pictureUrl *web.CustomURL,
	authProvider string,
	clientInfo *client.ClientInfo) (*users.User, error) {
	//authUser, err := FindUserByEmail(email)

	//if err == nil {
	//	return authUser, nil
	//}

	log.Debug().Msgf("create user from oauth2 %s %s %s", email, name, pictureUrl)

	// user does not exist so create. We trust oauth2 so run in admin mode to bypass locked check and set email as verified
	return CreateUser(ctx, email, name, pictureUrl, true, authProvider, clientInfo, false)

}

func FindAuthProviderByName(ctx context.Context, name string) (*users.AuthProvider, error) {

	txRun := sysdb.NewTxRun(pool)

	authProvider := users.AuthProvider{}

	if err := txRun.Run(ctx, func(ctx context.Context, tx pgx.Tx) error {
		// run insert every time with on conflict
		if _, err := tx.Exec(ctx,
			InsertAuthProviderSql,
			pgx.NamedArgs{"name": name}); err != nil {
			return err
		}

		if err := tx.QueryRow(ctx,
			FindAuthProviderByNameSql,
			pgx.NamedArgs{"name": name}).Scan(&authProvider.ID, &authProvider.Name); err != nil {
			return err
		}

		return nil
	}); err != nil {
		return nil, err
	}

	return &authProvider, nil
}

func AddUserAuthProvider(ctx context.Context,
	user *users.User,
	authProvider *users.AuthProvider) error {

	txRun := sysdb.NewTxRun(pool)

	err := txRun.Run(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx,
			InsertUserAuthProviderSql,
			pgx.NamedArgs{"user_id": user.ID, "auth_provider_id": authProvider.ID}); err != nil {
			return err
		}

		if _, err := tx.Exec(ctx,
			UpdateUserAuthProviderSql,
			pgx.NamedArgs{"user_id": user.ID, "auth_provider_id": authProvider.ID}); err != nil {
			return err
		}

		return nil
	})

	return err
}

func CreateUser(ctx context.Context,
	email *webforms.EmailAddress,
	name string,
	pictureUrl *web.CustomURL,
	emailIsVerified bool,
	authProvider string,
	client *client.ClientInfo,
	admin bool) (*users.User, error) {

	// if err := CheckPassword(password); err != nil {
	// 	return nil, err
	// }

	// hash := HashPassword(password)

	// default to unverified i.e. if time is epoch (1970) assume
	// unverified
	var emailVerifiedAt *time.Time = nil //userdb.EmailNotVerifiedDate

	// we flag that the email has been verified using the current time
	// as a boolean flag for verification.
	if emailIsVerified {
		now := time.Now().UTC()
		emailVerifiedAt = &now
	}

	log.Debug().Msgf("%s %s", email.String(), emailVerifiedAt)

	// we can check if row was inserted or updated using the returned 'inserted' boolean
	isNewUser := false

	user := &users.User{}

	txRun := sysdb.NewTxRun(pool)

	if err := txRun.Run(ctx, func(ctx context.Context, tx pgx.Tx) error {

		//log.Debug().Msgf("create user with timezone %s %s", email.String(), client.Timezone.String())

		if err := tx.QueryRow(ctx,
			InsertOrUpdateUserSql,
			pgx.NamedArgs{
				"email":             email,
				"name":              name,
				"picture_url":       pictureUrl,
				"email_verified_at": emailVerifiedAt,
			},
		).Scan(
			&user.ID,
			&user.Name,
			&user.Email,
			&user.PictureUrl,
			&user.IsLocked,
			&user.HashedPassword,
			&user.EmailVerifiedAt,
			&user.CreatedAt,
			&user.UpdatedAt,
			&isNewUser); err != nil {
			log.Debug().Msgf("error making person %s %v", email, err)
			return err
		}

		// log out user if they are logged in and we log in again
		// Logout, we ignore errors
		LogoutTx(ctx, tx, user.ID, users.LogoutReasonNewLogin)

		if err := LoginTx(ctx, tx, user.ID, client); err != nil {
			return err
		}

		//log.Debug().Msgf("created user %v who exists %v", authUser, !isNewUser)

		if isNewUser {
			group, err := FindGroupByNameTx(ctx, tx, users.GroupLogin)

			if err != nil {
				return err
			}

			// Give user standard role and ability to login
			if err := setUserGroupTx(ctx, tx, user, group.ID, admin); err != nil {
				log.Debug().Msgf("error adding user to group %s %v", email, err)
				return err
			}

			if err := CreateApiKeyForUserTx(ctx, tx, user, admin); err != nil {
				return err
			}

			log.Debug().Msgf("created user end %v", user)
		}

		// add a users groups etc
		return AddAccessControlToUserTx(ctx, tx, admin, user)
	}); err != nil {
		return nil, err
	}

	// Add groups and keys to user
	return user, nil
}

func LoginTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, client *client.ClientInfo) error {
	_, err := tx.Exec(ctx,
		InsertLoginSql,
		pgx.NamedArgs{
			"user_id":    userID,
			"client_ip":  client.ClientIP,
			"user_agent": client.UserAgent,
			"region":     client.Region,
			"city":       client.City,
			"country":    client.Country,
			"timezone":   client.Timezone,
			"latitude":   client.Latitude,
			"longitude":  client.Longitude,
		},
	)
	return err
}

// Logout updates the most recent login record for the given user to set the logged_out_at timestamp and logout reason.
func Logout(ctx context.Context, userID uuid.UUID, reason string) error {
	txRun := sysdb.NewTxRun(pool)

	if err := txRun.Run(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return LogoutTx(ctx, tx, userID, reason)
	}); err != nil {
		return err
	}
	return nil
}

func LogoutTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, reason string) error {
	_, err := tx.Exec(ctx,
		LogoutSql,
		pgx.NamedArgs{
			"id":            userID,
			"logout_reason": reason,
		},
	)
	return err
}

func NewUserSearchResults(ul []*users.User, stats *sysdb.RecordStats) *UserSearchResults {
	return &UserSearchResults{
		Stats: stats,
		Users: ul,
	}
}

// scanUser scans a single row into a User struct.
// Row can either be from QueryRow or Query, as long as it implements Scan.
func scanUser(row RowScan, user *users.User) error {
	return row.Scan(
		&user.ID,
		&user.Name,
		&user.Email,
		&user.PictureUrl,
		&user.IsLocked,
		&user.HashedPassword,
		&user.EmailVerifiedAt,
		&user.CreatedAt,
		&user.UpdatedAt,
	)
}
