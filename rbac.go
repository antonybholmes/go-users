package users

import (
	"slices"
	"uuid"

	"github.com/antonybholmes/go-sys/collections"
	sysdb "github.com/antonybholmes/go-sys/db"
)

type (
	Role struct {
		Name        string   `json:"name"`
		Permissions []string `json:"permissions"`
	}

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

	RoleSuper = "root::*:*"
	RoleAdmin = "admin::*:*"
	//RoleUser  = "user:*"
	RoleWebLogin = "login::web:login"
	//RoleRdfRead  = "rdf:read:*"

	AdminPermission    = "*:*"
	WebLoginPermission = "web:login"

	GroupUser  = "users"
	GroupAdmin = "admins"
	GroupSuper = "superusers"
	GroupLogin = "login"
)

func userHasRole(groups []*RBACGroup, f func(roles collections.Set[string]) bool) bool {
	permissions := collections.NewSet[string]()

	for _, g := range groups {
		for _, r := range g.Roles {
			for _, p := range r.Permissions {
				// of the form role::resource:action
				permissions.Add(r.Name + RolePermissionSep + p.Name)
			}
		}
	}

	return f(permissions)
}

func UserHasSuperRole(user *User) bool {
	return userHasRole(user.Groups, func(roles collections.Set[string]) bool {
		return roles.Has(RoleSuper)
	})
}

func UserHasAdminRole(user *User) bool {
	return userHasRole(user.Groups, func(roles collections.Set[string]) bool {
		return roles.Has(RoleAdmin) || roles.Has(RoleSuper)
	})
}

func UserHasWebLoginInRole(user *User) bool {
	return userHasRole(user.Groups, func(roles collections.Set[string]) bool {
		return roles.Has(RoleWebLogin)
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

// Simplify user groups to role permissions for use in tokens etc which
// don't need the full group structure but just the roles and permissions
func GetRolesFromUser(user *User) []*Role {
	ret := make([]*Role, 0, len(user.Groups))

	used := collections.NewSet[uuid.UUID]()

	for _, g := range user.Groups {
		for _, r := range g.Roles {
			// skip if we have already added this role
			if used.Has(r.ID) {
				continue
			}

			used.Add(r.ID)

			rp := &Role{
				Name:        r.Name,
				Permissions: make([]string, 0, len(r.Permissions)),
			}

			for _, p := range r.Permissions {
				rp.Permissions = append(rp.Permissions, p.Name)
			}

			ret = append(ret, rp)
		}
	}

	return ret
}

func FormatRole(roleName, permission string) string {
	return roleName + "::" + permission
}

func FlattenRole(role *Role) []string {
	ret := make([]string, 0, len(role.Permissions))

	for _, p := range role.Permissions {
		ret = append(ret, FormatRole(role.Name, p))
	}

	return ret
}

// FlattenRoles converts a slice of RolePermissions to a flat slice of strings
// in the format "role:permission"
func FlattenRoles(roles []*Role) []string {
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
func RolesToPermissions(roles []*Role) []string {
	permissionSet := collections.NewSet[string]()

	for _, rp := range roles {
		for _, p := range rp.Permissions {
			permissionSet.Add(p)
		}
	}

	return collections.SortedKeys(permissionSet)
}

func hasRole(roles []*Role, f func(roles collections.Set[string]) bool) bool {
	roleSet := collections.NewSet[string]()

	for _, rp := range roles {
		roleSet.ListUpdate(FlattenRole(rp))

	}

	return f(roleSet)
}

func HasSuperRole(roles []*Role) bool {
	return hasRole(roles, func(roles collections.Set[string]) bool {
		return roles.Has(RoleSuper)
	})
}

func HasAdminRole(roles []*Role) bool {
	return hasRole(roles, func(roles collections.Set[string]) bool {
		return roles.Has(RoleAdmin) || roles.Has(RoleSuper)
	})
}

func HasWebLoginInRole(roles []*Role) bool {
	return hasRole(roles, func(roles collections.Set[string]) bool {
		return roles.Has(RoleWebLogin)
	})
}

func HasAdminPermission(permissions []string) bool {
	return slices.Contains(permissions, AdminPermission)
}

func HasWebLoginPermission(permissions []string) bool {
	return slices.Contains(permissions, WebLoginPermission)
}
