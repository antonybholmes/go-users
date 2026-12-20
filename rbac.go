package users

import (
	"slices"

	"github.com/antonybholmes/go-sys/collections"
	sysdb "github.com/antonybholmes/go-sys/db"
)

type (
	// RBACRole struct {
	// 	Name        string   `json:"name"`
	// 	Permissions []string `json:"permissions"`
	// }

	RBACEntity sysdb.UUIDEntity

	RBACPermission RBACEntity

	// RBACEntity struct {
	// 	Id          string `json:"id"`
	// 	Name        string `json:"name"`
	// 	Description string `json:"description,omitempty"`
	// }

	// RBACPermission struct {
	// 	RBACEntity
	// 	//Resource string `json:"resource"`
	// 	//Action   string `json:"action"`
	// }

	RBACRole struct {
		RBACEntity
		Permissions []*RBACPermission `json:"permissions"`
	}

	RBACGroup struct {
		RBACEntity
		Roles []*RBACRole `json:"roles"`
	}

	RBACResults struct {
		Groups      []*RBACGroup      `json:"groups"`
		Roles       []*RBACRole       `json:"roles"`
		Permissions []*RBACPermission `json:"permissions"`
	}
)

const (
	RolePermissionSep = "::"
	ResourceActionSep = ":"

	//RoleSuper = "root::*:*"
	//RoleAdmin = "admin::*:*"
	//RoleUser  = "user:*"
	//RoleWebLogin = "login::web:login"
	//RoleRdfRead  = "rdf:read:*"

	AdminPermission    = "*:*"
	WebLoginPermission = "web:login"

	GroupUser  = "users"
	GroupAdmin = "admins"
	GroupSuper = "superusers"
	GroupLogin = "login"
)

// userHasPermission checks if any of the user's groups have a permission that satisfies the given function.
// The function f should return true if the permission matches the desired criteria. It will return true
// if any permission satisfies the function.
func userHasPermission(user *User, f func(permission string) bool) bool {

	for _, g := range user.Groups {
		for _, r := range g.Roles {
			for _, p := range r.Permissions {
				// of the form resource:action
				if f(p.Name) {
					return true
				}
			}
		}
	}

	return false
}

func UserHasSuperPermission(user *User) bool {
	return userHasPermission(user, func(permission string) bool {
		return permission == AdminPermission
	})
}

func UserHasWebLoginPermission(user *User) bool {
	return userHasPermission(user, func(permission string) bool {
		return permission == WebLoginPermission
	})
}

// func FlattenGroups(groups []*RBACGroup) []string {
// 	ret := make([]string, 0, len(groups))

// 	for _, g := range groups {
// 		for _, r := range g.Roles {
// 			for _, p := range r.Permissions {
// 				ret = append(ret, fmt.Sprintf("%s::%s::%s:%s", g.Name, r.Name, p.Resource, p.Action))
// 			}
// 		}
// 	}

// 	return ret
// }

// Return just the unique role:permission strings from groups
// func FlattenRolePermissionsFromGroups(groups []*RBACGroup) *sys.StringSet {
// 	roles := sys.NewStringSet()

// 	for _, g := range groups {
// 		for _, r := range g.Roles {
// 			for _, p := range r.Permissions {
// 				roles.Add(FormatRole(r.Name, p.Resource, p.Action))
// 			}
// 		}
// 	}

// 	//ret := make([]string, 0, roles.Len())

// 	//ret = append(ret, roles.Keys()...)

// 	//slices.Sort(ret)

// 	return roles //.Keys()
// }

func FlattenRole(role *RBACRole) []string {
	ret := make([]string, 0, len(role.Permissions))

	for _, p := range role.Permissions {
		ret = append(ret, role.Name+"::"+p.Name)
	}

	return ret
}

// FlattenRoles converts a slice of RolePermissions to a flat slice of strings
// in the format "role:permission"
func FlattenRoles(roles []*RBACRole) []string {
	ret := make([]string, 0, len(roles)*2)

	for _, rp := range roles {
		ret = append(ret, FlattenRole(rp)...)
	}

	return ret
}

// func FormatPermission(permission string) string {
// 	return fmt.Sprintf("%s:%s", permission.Resource, permission.Action)
// }

// Get a sorted list of unique permissions from a list of roles
func RolesToPermissions(roles []*RBACRole) []string {
	permissionSet := collections.NewSet[string]()

	for _, rp := range roles {
		for _, p := range rp.Permissions {
			permissionSet.Add(p.Name)
		}
	}

	return collections.SortedKeys(permissionSet)
}

// Returns the unique permissions for a given user object as a sorted slice of strings.
// This function is not database related and only inspects the user's in-memory group and role data.
func UserPermissions(user *User) []string {
	if user == nil || user.Groups == nil || len(user.Groups) == 0 {
		return nil
	}

	permissions := collections.NewSet[string]()

	for _, g := range user.Groups {
		for _, r := range g.Roles {
			for _, p := range r.Permissions {
				permissions.Add(p.Name)
			}
		}
	}

	return collections.SortedKeys(permissions)
}

// HasAdminPermission checks if the given permissions slice contains the admin permission.
// Primarily for use with permissions in a jwt as a quick check for admin access and
// does not check the user's roles or groups directly.
func HasAdminPermission(permissions []string) bool {
	return slices.Contains(permissions, AdminPermission)
}

// HasPermission checks if the given permissions slice contains the specified permission.
func HasWebLoginPermission(permissions []string) bool {
	return slices.Contains(permissions, WebLoginPermission)
}
