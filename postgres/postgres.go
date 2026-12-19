package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/antonybholmes/go-web/client"
	webforms "github.com/antonybholmes/go-web/forms"

	sysdb "github.com/antonybholmes/go-sys/db"
	"github.com/antonybholmes/go-sys/log"
	"github.com/antonybholmes/go-users"
	webclient "github.com/antonybholmes/go-web/client"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type PostgresUserDB struct {
	Pool *pgxpool.Pool
	//ctx  context.Context
}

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
		FROM users
		`

	UsersSql = SelectUsersSql + ` ORDER BY name, email LIMIT @limit OFFSET @offset`

	FindUserByIdSql = SelectUsersSql + ` WHERE users.id = @id::uuid`

	FindUserByEmailSql = SelectUsersSql + ` WHERE users.email = @email`

	//FindUserByUsernameSql = SelectUsersSql + ` WHERE users.username = @username`

	FindUserByApiKeySql = `SELECT 
		id, 
		user_id, 
		api_key
		FROM api_keys 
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

	RolesSql = `SELECT 
		id, 
		name, 
		description
		FROM roles 
		ORDER BY rbac.roles.name`

	UserGroupsSql = `SELECT DISTINCT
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

	// We use null checks on the location fields to avoid overwriting existing values with empty strings
	InsertOrUpdateUserSql = `INSERT INTO users (
			email, 
			password, 
			name, 
			picture_url, 
			email_verified_at,
		) 
		VALUES (
			@email, 
			@password, 
			@name, 
			@picture_url, 
			@email_verified_at,
		) 
		ON CONFLICT (email) DO UPDATE SET 
			password = EXCLUDED.password,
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
			(created_at = updated_at) AS inserted`

	InsertLoginSql = `INSERT INTO logins (
			user_id, 
			ip_address,
			user_agent,
			region,
			city,
			country,
			timezone
		) 
		VALUES(
			@user_id, 
			@ip_address, 
			@user_agent, 
			@region, 
			@city, 
			@country, 
			@timezone
		)`

	LastLoginSql = `SELECT
			id,
			ip_address,
			user_agent,
			region,
			city,
			country,
			timezone,
			created_at,
			updated_at
		FROM logins 
		WHERE user_id = @id::uuid 
		ORDER BY created_at DESC LIMIT 1`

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
			users.id = @id::uuid
		RETURNING 
			email_verified_at`

	SetPasswordSql = `UPDATE users SET password = @password WHERE users.id = @id::uuid`
	//SetUsernameSql      = `UPDATE users SET username = @username WHERE users.id = @id::uuid`

	SetInfoSql       = `UPDATE users SET name = @name WHERE users.id = @id::uuid`
	SetEmailSql      = `UPDATE users SET email = @email WHERE users.id = @id::uuid`
	SetPictureUrlSql = `UPDATE users SET picture_url = @picture_url WHERE users.id = @id::uuid`

	DeleteUserSql = `DELETE FROM users WHERE id = @id::uuid`

	CountUsersSql = `SELECT COUNT(ID) FROM users`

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

	GroupsSql = `SELECT 
		rbac.groups.id, 
		rbac.groups.name,
		rbac.groups.description 
		FROM rbac.groups
		ORDER BY rbac.groups.name`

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

	UpdateUserAuthProviderSql = `UPDATE user_auth_providers SET updated_at = @time 
		WHERE user_id = @user_id AND auth_provider_id = @auth_provider_id`

	UserAuthProvidersSql = `SELECT
		ap.id as id,
		ap.name as name,
		uap.updated_at as updated_at
		FROM user_auth_providers uap
		JOIN auth_providers ap ON uap.auth_provider_id = ap.id
		WHERE uap.user_id = @id::uuid`
)

func NewPostgresUserDB(pool *pgxpool.Pool) (*PostgresUserDB, error) {
	return &PostgresUserDB{
		Pool: pool,
	}, nil
}

func (pgdb *PostgresUserDB) Db() *pgxpool.Pool {
	return pgdb.Pool
}

func (pgdb *PostgresUserDB) NumUsers(ctx context.Context) (int, error) {

	var n int

	err := pgdb.Pool.QueryRow(ctx, CountUsersSql).Scan(&n)

	if err != nil {
		return 0, err
	}

	return n, nil
}

func (pgdb *PostgresUserDB) Users(ctx context.Context, page *sysdb.RecordPage) ([]*users.User, error) {

	tx, err := pgdb.Pool.BeginTx(ctx, pgx.TxOptions{
		AccessMode: pgx.ReadOnly,
	})

	if err != nil {
		return nil, err
	}

	defer tx.Rollback(ctx)

	rows, err := tx.Query(ctx,
		UsersSql,
		pgx.NamedArgs{"limit": page.PageSize, "offset": (page.Page - 1) * page.PageSize})

	if err != nil {
		return nil, err
	}

	defer rows.Close()

	authUsers := make([]*users.User, 0, page.PageSize)

	for rows.Next() {
		// need to initialize slices here to avoid nil
		authUser := users.User{
			Groups:     make([]*users.RBACGroup, 0, 5),
			ApiKeys:    make([]uuid.UUID, 0, 5),
			ClientInfo: &webclient.ClientInfo{},
		}

		err := rows.Scan(&authUser.ID,
			&authUser.Name,
			&authUser.Email,
			&authUser.PictureUrl,
			&authUser.IsLocked,
			&authUser.HashedPassword,
			&authUser.ClientInfo.Region,
			&authUser.ClientInfo.City,
			&authUser.ClientInfo.Country,
			&authUser.ClientInfo.Timezone,
			&authUser.EmailVerifiedAt,
			&authUser.CreatedAt,
			&authUser.UpdatedAt)

		if err != nil {
			log.Debug().Msgf("users err %s", err)
			return nil, err
		}

		authUsers = append(authUsers, &authUser)
	}

	// Move this to separate loop because tx doesn't like multiple
	// nested queries, so we complete the rows query above, then
	// run separate ones to add groups etc.
	for _, authUser := range authUsers {

		err = pgdb.AddGroupsToUser(ctx, tx, authUser)

		if err != nil {
			return nil, err
		}

		err = pgdb.AddAuthProvidersToUser(ctx, tx, authUser)

		if err != nil {
			return nil, err
		}

	}

	return authUsers, nil
}

func (pgdb *PostgresUserDB) DeleteUser(ctx context.Context, id uuid.UUID) error {

	authUser, err := pgdb.FindUserByID(ctx, id)

	if err != nil {
		return err
	}

	if users.UserHasAdminRole(authUser) {
		return users.NewAccountError("cannot delete admin account")
	}

	_, err = pgdb.Pool.Exec(ctx, DeleteUserSql, pgx.NamedArgs{"id": id})

	if err != nil {
		return err
	}

	return nil
}

func (pgdb *PostgresUserDB) FindUserByEmail(ctx context.Context, email *webforms.EmailAddress) (*users.User, error) {
	if email == nil || email.Address == "" {
		return nil, users.NewAccountError("email is empty")
	}

	return pgdb.findUser(ctx,
		FindUserByEmailSql,
		pgx.NamedArgs{"email": email})
}

// func (pgdb *PostgresUserDB) FindUserByUsername(ctx context.Context, username string) (*users.User, error) {
// 	if username == "" {
// 		return nil, users.NewAccountError("username is empty")
// 	}

// 	if strings.Contains(username, "@") {
// 		email, err := mail.ParseAddress(username)

// 		if err != nil {
// 			return nil, err
// 		}

// 		return pgdb.FindUserByEmail(ctx, email)
// 	}

// 	err := users.CheckUsername(username)

// 	if err != nil {
// 		return nil, err
// 	}

// 	return pgdb.findUser(ctx,
// 		FindUserByUsernameSql,
// 		pgx.NamedArgs{"username": username})
// }

func (pgdb *PostgresUserDB) FindUserByID(ctx context.Context, id uuid.UUID) (*users.User, error) {
	// the special nil UUID is reserved and cannot be used as user id
	if id == uuid.Nil() {
		return nil, users.NewAccountError("user id is empty")
	}

	return pgdb.findUser(ctx, FindUserByIdSql, pgx.NamedArgs{"id": id})
}

// Helper function used by various FindUser methods. Converts a db row to an AuthUser
func (pgdb *PostgresUserDB) findUser(ctx context.Context,
	sql string,
	sqlParams pgx.NamedArgs) (*users.User, error) {

	authUser := users.User{ClientInfo: &webclient.ClientInfo{}}

	txRun := sysdb.NewTxRun(pgdb.Pool).ReadOnly(true)

	if err := txRun.Run(ctx, func(ctx context.Context, tx pgx.Tx) error {

		row := tx.QueryRow(ctx, sql, sqlParams)

		err := row.Scan(&authUser.ID,
			&authUser.Name,
			&authUser.Email,
			&authUser.PictureUrl,
			&authUser.IsLocked,
			&authUser.HashedPassword,
			&authUser.ClientInfo.Region,
			&authUser.ClientInfo.City,
			&authUser.ClientInfo.Country,
			&authUser.ClientInfo.Timezone,
			&authUser.EmailVerifiedAt,
			&authUser.CreatedAt,
			&authUser.UpdatedAt)

		if err != nil {
			return err
		}

		err = pgdb.addToUser(ctx, tx, &authUser)
		if err != nil {
			return err
		}

		return nil
	}); err != nil {
		return nil, err
	}

	return &authUser, nil
}

// Helper function to add groups, auth providers, and API keys to a user
func (pgdb *PostgresUserDB) addToUser(ctx context.Context,
	tx pgx.Tx,
	authUser *users.User) error {

	err := pgdb.AddGroupsToUser(ctx, tx, authUser)
	if err != nil {
		log.Error().Msgf("error adding roles to user %s %v", authUser.ID, err)
		return err
	}

	err = pgdb.AddClientInfoToUser(ctx, tx, authUser)
	if err != nil {
		log.Error().Msgf("error adding client info to user %s %v", authUser.ID, err)
		return err
	}

	err = pgdb.AddAuthProvidersToUser(ctx, tx, authUser)
	if err != nil {
		return err
	}

	// err = pgdb.AddApiKeysToUser(ctx, tx, authUser)
	// if err != nil {
	// 	return err
	// }

	return nil
}

func (pgdb *PostgresUserDB) FindUserByApiKey(ctx context.Context, key uuid.UUID) (*users.User, error) {

	var id string
	var userId uuid.UUID
	//var createdAt int64

	err := pgdb.Pool.QueryRow(ctx, FindUserByApiKeySql, pgx.NamedArgs{"api_key": key}).Scan(&id,
		&userId, &key)

	if err != nil {
		return nil, err
	}

	return pgdb.FindUserByID(ctx, userId)
}

func (pgdb *PostgresUserDB) AddGroupsToUser(ctx context.Context,
	tx pgx.Tx,
	authUser *users.User) error {

	groups, err := pgdb.UserGroups(ctx, tx, authUser.ID)

	if err != nil {
		return err
	}

	log.Debug().Msgf("adding groups to user %s, count %d", authUser.ID, len(groups))

	log.Debug().Msgf("groups: %+v", groups[0])

	authUser.Groups = groups //append(authUser.Groups, groups...)

	return nil
}

func (pgdb *PostgresUserDB) AddAuthProvidersToUser(ctx context.Context, tx pgx.Tx, user *users.User) error {

	rows, err := tx.Query(ctx, UserAuthProvidersSql, pgx.NamedArgs{"id": user.ID})

	if err != nil {
		return users.NewAccountError("user auth providers not found: " + err.Error())
	}

	defer rows.Close()

	user.AuthProviders = make([]*users.AuthProvider, 0, 10)

	for rows.Next() {
		var provider users.AuthProvider

		err := rows.Scan(
			&provider.ID,
			&provider.Name,
			&provider.UpdatedAt)

		if err != nil {
			log.Error().Msgf("error scanning user groups %v", err)
			return fmt.Errorf("user roles not found: %v", err)
		}

		user.AuthProviders = append(user.AuthProviders, &provider)
	}

	log.Debug().Msgf("added auth providers to user %s, count %d", user.ID, len(user.AuthProviders))

	return nil
}

func (pgdb *PostgresUserDB) AddApiKeysToUser(ctx context.Context, tx pgx.Tx, user *users.User) error {

	rows, err := tx.Query(ctx, UserApiKeysSql, pgx.NamedArgs{"id": user.ID})

	if err != nil {
		return errors.New("user api keys not found")
	}

	defer rows.Close()

	user.ApiKeys = make([]uuid.UUID, 0, 10)

	var id string
	var key uuid.UUID

	for rows.Next() {

		err := rows.Scan(&id, &key)

		if err != nil {
			return err
		}
		user.ApiKeys = append(user.ApiKeys, key)
	}

	return nil
}

// Get the groups for a specific user by their user ID.
// This includes the roles and permissions associated with each group.
func (pgdb *PostgresUserDB) UserGroups(ctx context.Context,
	tx pgx.Tx,
	userID uuid.UUID) ([]*users.RBACGroup, error) {

	log.Debug().Msgf("getting user groups for %s", userID)

	rows, err := tx.Query(ctx, UserGroupsSql, pgx.NamedArgs{"id": userID})
	if err != nil {
		log.Debug().Msgf("user err %v", err)
		return nil, fmt.Errorf("user roles not found")
	}

	defer rows.Close()

	groups := make([]*users.RBACGroup, 0, 10)

	var currentGroup *users.RBACGroup = nil
	var currentRole *users.RBACRole = nil
	var currentPermission *users.RBACPermission = nil

	var groupId uuid.UUID
	var group string
	var roleId uuid.UUID
	var role string
	var permissionId uuid.UUID
	var permission string

	for rows.Next() {

		err := rows.Scan(
			&groupId,
			&group,
			&roleId,
			&role,
			&permissionId,
			&permission)

		if err != nil {
			log.Error().Msgf("error scanning user groups %v", err)
			return nil, fmt.Errorf("user roles not found: %v", err)
		}

		if currentGroup == nil || currentGroup.ID != groupId {
			currentGroup = &users.RBACGroup{}
			currentGroup.ID = groupId
			currentGroup.Name = group
			currentGroup.Roles = make([]*users.RBACRole, 0, 10)
			groups = append(groups, currentGroup)
		}

		if currentRole == nil || currentRole.ID != roleId {
			currentRole = &users.RBACRole{}
			currentRole.ID = roleId
			currentRole.Name = role
			currentRole.Permissions = make([]*users.RBACPermission, 0, 10)

			currentGroup.Roles = append(currentGroup.Roles, currentRole)
		}

		currentPermission = &users.RBACPermission{}
		currentPermission.ID = permissionId
		currentPermission.Name = permission

		//log.Debug().Msgf("current permission: %v %v", currentRole, currentPermission)

		currentRole.Permissions = append(currentRole.Permissions, currentPermission)

	}

	return groups, nil
}

func (pgdb *PostgresUserDB) LastLogin(ctx context.Context, userID uuid.UUID) (*client.ClientInfo, error) {

	var client client.ClientInfo

	err := pgdb.Pool.QueryRow(ctx, LastLoginSql, pgx.NamedArgs{"id": userID}).Scan(
		&client.ID,
		&client.ClientIP,
		&client.UserAgent,
		&client.Region,
		&client.City,
		&client.Country,
		&client.Timezone,
		&client.CreatedAt,
		&client.UpdatedAt,
	)

	if err != nil {
		return nil, fmt.Errorf("last login not found: %v", err)
	}

	return &client, nil
}

func (pgdb *PostgresUserDB) AddClientInfoToUser(ctx context.Context,
	tx pgx.Tx,
	authUser *users.User) error {

	clientInfo, err := pgdb.LastLogin(ctx, authUser.ID)

	if err != nil {
		return err
	}

	log.Debug().Msgf("adding last login to user %s", authUser.ID)

	authUser.ClientInfo = clientInfo

	return nil
}

func (pgdb *PostgresUserDB) Groups(ctx context.Context) ([]*users.RBACGroup, error) {

	rows, err := pgdb.Pool.Query(ctx, GroupsSql)

	if err != nil {
		return nil, err
	}

	defer rows.Close()

	var groups []*users.RBACGroup

	for rows.Next() {
		var group users.RBACGroup
		err := rows.Scan(&group.ID,
			&group.Name,
			&group.Description)

		if err != nil {
			return nil, err
		}
		groups = append(groups, &group)

	}

	return groups, nil
}

func (pgdb *PostgresUserDB) Roles(ctx context.Context) ([]*users.RBACRole, error) {

	rows, err := pgdb.Pool.Query(ctx, RolesSql)

	if err != nil {
		return nil, err
	}

	defer rows.Close()

	var roles []*users.RBACRole

	for rows.Next() {
		var role users.RBACRole
		err := rows.Scan(&role.ID,
			&role.Name,
			&role.Description)

		if err != nil {
			return nil, err
		}

		roles = append(roles, &role)
	}

	return roles, nil
}

func (pgdb *PostgresUserDB) FindRoleByName(ctx context.Context, name string) (*users.RBACRole, error) {

	var role users.RBACRole

	err := pgdb.Pool.QueryRow(ctx, FindRoleByNameSql, pgx.NamedArgs{"name": name}).Scan(&role.ID,
		&role.Name,
		&role.Description)

	if err != nil {
		return nil, users.NewAccountError(name + " role not found")
	}

	return &role, nil
}

func (pgdb *PostgresUserDB) FindRoleByID(ctx context.Context, id uuid.UUID) (*users.RBACRole, error) {

	var role users.RBACRole

	err := pgdb.Pool.QueryRow(ctx, FindRoleByIDSql, pgx.NamedArgs{"id": id}).Scan(&role.ID,
		&role.Name,
		&role.Description)

	if err != nil {
		return nil, users.NewAccountError(fmt.Sprintf("%s role not found: %v", id, err))
	}

	return &role, nil
}

// FindGroupByName finds group by public id or name
func (pgdb *PostgresUserDB) FindGroupByID(ctx context.Context, id uuid.UUID) (*users.RBACGroup, error) {

	var group users.RBACGroup

	err := pgdb.Pool.QueryRow(ctx,
		FindGroupByIDSql,
		pgx.NamedArgs{"id": id}).Scan(&group.ID,
		&group.Name,
		&group.Description)

	if err != nil {
		return nil, users.NewAccountError(fmt.Sprintf("%s group not found: %v", id, err))
	}

	return &group, nil
}

func (pgdb *PostgresUserDB) findGroupByName(ctx context.Context, tx pgx.Tx, name string) (*users.RBACGroup, error) {

	var group users.RBACGroup

	err := tx.QueryRow(ctx,
		FindGroupByNameSql,
		pgx.NamedArgs{"name": name}).Scan(&group.ID,
		&group.Name,
		&group.Description)

	if err != nil {
		return nil, users.NewAccountError(fmt.Sprintf("%s group not found: %v", name, err))
	}

	return &group, nil
}

// set that the email is verified by updating the verification timestamp
// to something other than epoch date
func (pgdb *PostgresUserDB) SetEmailIsVerified(ctx context.Context, user *users.User) (*time.Time, error) {
	var emailVerifiedAt *time.Time = nil

	if err := pgdb.Pool.QueryRow(ctx,
		SetEmailVerifiedSql,
		pgx.NamedArgs{"id": user.ID}).Scan(&emailVerifiedAt); err != nil {
		return nil, users.NewAccountError("could not verify email address")
	}

	user.EmailVerifiedAt = emailVerifiedAt

	return emailVerifiedAt, nil
}

// func (pgdb *PostgresUserDB) SetUsername(ctx context.Context, user *users.User, username string, adminMode bool) (string, error) {
// 	if !adminMode && user.IsLocked {
// 		return "", users.NewAccountError("account is locked and cannot be edited")
// 	}

// 	_, err := pgdb.Pool.Exec(ctx, SetUsernameSql, pgx.NamedArgs{"username": username, "id": user.ID})

// 	if err != nil {
// 		return "", users.NewAccountError("could not update username")
// 	}

// 	user.Username = username

// 	return username, err
// }

func (pgdb *PostgresUserDB) SetPassword(ctx context.Context,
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

	hash := ""

	if password != "" {
		hash = users.HashPassword(password)
	}

	_, err = pgdb.Pool.Exec(ctx, SetPasswordSql, pgx.NamedArgs{"password": hash, "id": user.ID})

	if err != nil {
		return "", users.NewAccountError("could not update password")
	}

	user.HashedPassword = hash

	return hash, err
}

func (pgdb *PostgresUserDB) SetUserInfo(ctx context.Context,
	user *users.User,
	name string,
	adminMode bool) error {

	if !adminMode {
		if user.IsLocked {
			return users.NewAccountError("account is locked and cannot be edited")
		}

		err := users.CheckName(name)

		if err != nil {
			return err
		}
	}

	_, err := pgdb.Pool.Exec(ctx,
		SetInfoSql,
		pgx.NamedArgs{
			"name": name,
			"id":   user.ID})

	if err != nil {
		return users.NewAccountError("could not update user info")
	}

	return nil
}

func (pgdb *PostgresUserDB) SetEmailAddress(ctx context.Context,
	user *users.User,
	address *webforms.EmailAddress,
	adminMode bool) error {

	if !adminMode && user.IsLocked {
		return users.NewAccountError("account is locked and cannot be edited")
	}

	_, err := pgdb.Pool.Exec(ctx, SetEmailSql, pgx.NamedArgs{"email": address, "id": user.ID})

	if err != nil {
		return users.NewAccountError("could not update email address")
	}

	return nil
}

func (pgdb *PostgresUserDB) SetPictureUrl(ctx context.Context,
	user *users.User,
	pictureUrl string,
	adminMode bool) error {

	if !adminMode && user.IsLocked {
		return users.NewAccountError("account is locked and cannot be edited")
	}

	_, err := pgdb.Pool.Exec(ctx, SetPictureUrlSql, pgx.NamedArgs{"picture_url": pictureUrl, "id": user.ID})

	if err != nil {
		return users.NewAccountError("could not update picture URL")
	}

	return nil
}

func (pgdb *PostgresUserDB) SetUserGroups(ctx context.Context,

	user *users.User,
	groups []uuid.UUID,
	adminMode bool) error {

	txRun := sysdb.NewTxRun(pgdb.Pool)

	if err := txRun.Run(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return pgdb.setUserGroupsTx(ctx, tx, user, groups, adminMode)
	}); err != nil {
		return err
	}

	return nil
}

func (pgdb *PostgresUserDB) setUserGroupsTx(ctx context.Context,
	tx pgx.Tx,
	user *users.User,
	groups []uuid.UUID,
	adminMode bool) error {
	if !adminMode && user.IsLocked {
		return users.NewAccountError("account is locked and cannot be edited")
	}

	// remove existing roles,
	_, err := tx.Exec(ctx, DeleteUserGroupsSql, pgx.NamedArgs{"id": user.ID})

	if err != nil {
		return err
	}

	for _, group := range groups {
		g, err := pgdb.FindGroupByID(ctx, group)

		if err != nil {
			return err
		}

		err = pgdb.addUserToGroup(ctx, tx, user, g, adminMode)

		if err != nil {
			return users.NewAccountError(fmt.Sprintf("could not add user to group %s: %v", group, err))
		}
	}

	return nil
}

func (pgdb *PostgresUserDB) addUserToGroup(ctx context.Context,
	tx pgx.Tx,
	user *users.User,
	group *users.RBACGroup,
	adminMode bool) error {
	if !adminMode && user.IsLocked {
		return users.NewAccountError("account is locked and cannot be edited")
	}

	_, err := tx.Exec(ctx, InsertUserGroupSql, pgx.NamedArgs{"user_id": user.ID, "group_id": group.ID})

	if err != nil {
		return users.NewAccountError(fmt.Sprintf("could not add user to group: %v", err))
	}

	return nil
}

func (pgdb *PostgresUserDB) CreateApiKeyForUser(ctx context.Context,
	user *users.User, adminMode bool) error {
	if !adminMode && user.IsLocked {
		return users.NewAccountError("account is locked and cannot be edited")
	}

	uuid := uuid.NewV7()

	_, err := pgdb.Pool.Exec(ctx,
		InsertApiKeySql,
		pgx.NamedArgs{"user_id": user.ID, "api_key": uuid})

	if err != nil {
		return err
	}

	return nil
}

// func (pgdb *pgdb) SetOtp(userId string, otp string) error {
// 	_, err := pgdb.setOtpStmt.Exec(pgdb.ctx,otp, userId)

// 	return err
// }

func (pgdb *PostgresUserDB) CreateUserFromSignup(ctx context.Context,
	user *users.UserBodyReq,
	location *webclient.ClientInfo) (*users.User, error) {

	// The default username is email address unless a username is provided
	// userName := email.Address

	// if user.Username != "" {
	// 	userName = user.Username
	// }

	// assume email is not verified
	return pgdb.CreateUser(ctx,
		user.Email,
		user.Password,
		user.Name,
		user.PictureUrl,
		false,
		"edb",
		false,
		location)
}

// Gets the user info from the database and auto creates user if
// user does not exist since we Auth0 has authenticated them
func (pgdb *PostgresUserDB) CreateUserFromOAuth2(ctx context.Context,
	email *webforms.EmailAddress,
	name string,
	pictureUrl string,
	authProvider string,
	location *webclient.ClientInfo) (*users.User, error) {
	//authUser, err := pgdb.FindUserByEmail(email)

	//if err == nil {
	//	return authUser, nil
	//}

	log.Debug().Msgf("create user from oauth2 %s %s %s", email, name, pictureUrl)

	// user does not exist so create. We trust oauth2 so run in admin mode to bypass locked check and set email as verified
	return pgdb.CreateUser(ctx, email, "", name, pictureUrl, true, authProvider, true, location)

}

func (pgdb *PostgresUserDB) FindAuthProviderByName(ctx context.Context, name string) (*users.AuthProvider, error) {
	// run insert every time with on conflict
	_, err := pgdb.Pool.Exec(ctx, InsertAuthProviderSql, pgx.NamedArgs{"name": name})

	if err != nil {
		return nil, err
	}

	row := pgdb.Pool.QueryRow(ctx, FindAuthProviderByNameSql, pgx.NamedArgs{"name": name})

	var authProvider users.AuthProvider

	err = row.Scan(&authProvider.ID, &authProvider.Name)

	if err != nil {
		return nil, err
	}

	return &authProvider, nil
}

func (pgdb *PostgresUserDB) AddUserAuthProvider(ctx context.Context,
	user *users.User,
	authProvider *users.AuthProvider) error {
	now := time.Now().UTC()

	_, err := pgdb.Pool.Exec(ctx,
		InsertUserAuthProviderSql,
		pgx.NamedArgs{"user_id": user.ID,
			"auth_provider_id": authProvider.ID})

	if err != nil {
		return err
	}

	_, err = pgdb.Pool.Exec(ctx,
		UpdateUserAuthProviderSql,
		pgx.NamedArgs{"user_id": user.ID,
			"auth_provider_id": authProvider.ID,
			"time":             now})

	return err
}

// Will create a user if they don't exist or otherwise update the
// existing user with info provided
// func (pgdb *PostgresUserDB) CreateOrUpdateUser(ctx context.Context,
// 	email *mail.Address,
// 	userName string,
// 	password string,
// 	name string,
// 	pictureUrl string,
// 	emailIsVerified bool,
// 	authProvider string,
// 	adminMode bool,
// 	timezone *time.Location) (*users.User, error) {
// 	err := users.CheckPassword(password)

// 	if err != nil {
// 		return nil, err
// 	}

// 	// Check if user exists and if they do, check passwords match.
// 	// We don't care about errors because errors signify the user
// 	// doesn't exist so we can continue and make the user
// 	authUser, _ := pgdb.FindUserByEmail(ctx, email)

// 	//log.Debug().Msgf("create user found %v %s", authUser, email)

// 	if authUser != nil {

// 		log.Debug().Msgf("user already exists, updating info %s %s", email.Address, pictureUrl)

// 		return pgdb.updateUser(ctx,
// 			authUser,
// 			email,
// 			userName,
// 			password,
// 			name,
// 			pictureUrl,
// 			emailIsVerified,
// 			authProvider,
// 			adminMode,
// 			timezone)
// 	}

// 	return pgdb.CreateUser(ctx,
// 		email,
// 		userName,
// 		password,
// 		name,
// 		pictureUrl,
// 		emailIsVerified,
// 		authProvider,
// 		adminMode,
// 		timezone,
// 	)
// }

func (pgdb *PostgresUserDB) CreateUser(ctx context.Context,
	email *webforms.EmailAddress,
	password string,
	name string,
	pictureUrl string,
	emailIsVerified bool,
	authProvider string,
	adminMode bool,
	client *webclient.ClientInfo) (*users.User, error) {

	err := users.CheckPassword(password)

	if err != nil {
		return nil, err
	}

	hash := users.HashPassword(password)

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
	var inserted bool

	authUser := &users.User{ClientInfo: client.Copy()}

	txRun := sysdb.NewTxRun(pgdb.Pool)

	if err := txRun.Run(ctx, func(ctx context.Context, tx pgx.Tx) error {

		log.Debug().Msgf("create user with timezone %s %s", email.String(), client.Timezone.String())

		err = tx.QueryRow(ctx,
			InsertOrUpdateUserSql,
			pgx.NamedArgs{
				"email":             email,
				"password":          hash,
				"name":              name,
				"picture_url":       pictureUrl,
				"email_verified_at": emailVerifiedAt,
				"region":            client.Region,
				"city":              client.City,
				"country":           client.Country,
				"timezone":          client.Timezone,
			},
		).Scan(
			&authUser.ID,
			&authUser.Name,
			&authUser.Email,
			&authUser.PictureUrl,
			&authUser.IsLocked,
			&authUser.HashedPassword,
			&authUser.ClientInfo.Region,
			&authUser.ClientInfo.City,
			&authUser.ClientInfo.Country,
			&authUser.ClientInfo.Timezone,
			&authUser.EmailVerifiedAt,
			&authUser.CreatedAt,
			&authUser.UpdatedAt,
			&inserted)

		if err != nil {
			log.Debug().Msgf("error making person %s %v", email, err)
			return err
		}

		tx.Exec(ctx,
			InsertLoginSql,
			pgx.NamedArgs{
				"user_id":    authUser.ID,
				"client_ip":  client.ClientIP,
				"user_agent": client.UserAgent,
				"region":     client.Region,
				"city":       client.City,
				"country":    client.Country,
				"timezone":   client.Timezone,
			},
		)

		// Call function again to get the user details
		//authUser, err := pgdb.FindUserByEmail(ctx, email)

		// if err != nil {
		// 	log.Debug().Msgf("find by error user %v", err)
		// 	return nil, err
		// }

		log.Debug().Msgf("created user %v who exists %v", authUser, !inserted)

		if inserted {
			group, err := pgdb.findGroupByName(ctx, tx, users.GroupLogin)

			if err != nil {
				return err
			}

			// Give user standard role and ability to login
			err = pgdb.addUserToGroup(ctx, tx, authUser, group, true)

			if err != nil {
				log.Debug().Msgf("error adding user to group %s %v", email, err)
				return err
			}

			err = pgdb.CreateApiKeyForUser(ctx, authUser, true)

			if err != nil {
				return err
			}

			log.Debug().Msgf("created user end %v", authUser)

		}

		// add a users groups etc
		return pgdb.addToUser(ctx, tx, authUser)

	}); err != nil {
		return nil, err
	}

	// Add groups and keys to user
	return authUser, nil
}

// func (pgdb *PostgresUserDB) updateUser(ctx context.Context,
// 	authUser *users.User,
// 	email *mail.Address,
// 	username string,
// 	password string,
// 	name string,
// 	pictureUrl string,
// 	emailIsVerified bool,
// 	authProvider string,
// 	adminMode bool,
// 	timezone *time.Location) (*users.User, error) {
// 	err := users.CheckPassword(password)

// 	log.Debug().Msgf("stupd %s", pictureUrl)

// 	if err != nil {
// 		return nil, err
// 	}

// 	log.Debug().Msgf("update user found   %s %s", email, pictureUrl)

// 	// user already exists so check if verified

// 	//if authUser.EmailVerifiedAt > userdb.EmailNotVerifiedDate {
// 	//	return nil, users.NewAccountError("user already registered: please sign up with a different email address")
// 	//}

// 	if emailIsVerified {
// 		_, err := pgdb.SetEmailIsVerified(ctx, authUser)

// 		if err != nil {
// 			return nil, err
// 		}

// 	}

// 	// if user is not verified, update the password since we assume
// 	// rightful owner of email address will keep trying until verified
// 	// this is to stop people blocking creation of accounts by just
// 	// signing up with email addresses they have no intention of
// 	// verifying. Since createUser is called by oauth2 signins and
// 	// may be updating an existing account, we do not update password
// 	// if user account is locked.

// 	canUpdate := adminMode || !authUser.IsLocked

// 	//_, err := pgdb.SetUsername(authUser, username, false)

// 	err = pgdb.SetUserInfo(ctx, authUser, username, name, canUpdate)

// 	if err != nil {
// 		return nil, err
// 	}

// 	_, err = pgdb.SetPassword(ctx, authUser, password, canUpdate)

// 	if err != nil {
// 		return nil, err
// 	}

// 	err = pgdb.SetPictureUrl(ctx, authUser, pictureUrl, adminMode)

// 	if err != nil {
// 		return nil, err
// 	}

// 	// add info about signin
// 	ap, err := pgdb.FindAuthProviderByName(ctx, authProvider)
// 	if err != nil {
// 		return nil, err
// 	}

// 	err = pgdb.AddUserAuthProvider(ctx, authUser, ap)

// 	if err != nil {
// 		return nil, err
// 	}

// 	// ensure user is the updated version
// 	return authUser, nil //pgdb.FindUserById(authUser.Id)

// }
