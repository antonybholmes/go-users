package users

import (
	"maps"
	"slices"
	"strings"

	"github.com/antonybholmes/go-sys/collections"
	sysdb "github.com/antonybholmes/go-sys/db"
	"github.com/antonybholmes/go-web"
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
		Permissions []*RBACPermission `json:"permissions,omitempty,omitzero"`
	}

	RBACGroup struct {
		RBACEntity
		Roles []*RBACRole `json:"roles,omitempty,omitzero"`
	}

	RBACResults struct {
		Groups      []*RBACGroup      `json:"groups,omitempty,omitzero"`
		Roles       []*RBACRole       `json:"roles,omitempty,omitzero"`
		Permissions []*RBACPermission `json:"permissions,omitempty,omitzero"`
	}
)

const (

	//RoleSuper = "root::*:*"
	//RoleAdmin = "admin::*:*"
	//RoleUser  = "user:*"
	//RoleWebLogin = "login::web:login"
	//RoleRdfRead  = "rdf:read:*"

	AdminPermission    web.Permission = "*:*"
	WebLoginPermission web.Permission = "web:login"

	GroupUser  = "users"
	GroupAdmin = "admins"
	GroupSuper = "superusers"
	GroupLogin = "login"
)

// userHasPermission checks if any of the user's groups have a permission that satisfies the given function.
// The function f should return true if the permission matches the desired criteria. It will return true
// if any permission satisfies the function.
func userHasPermission(user *User, f func(permission web.Permission) bool) bool {
	if user == nil {
		return false
	}

	// If user has direct permissions, check them first.
	if len(user.Permissions) != 0 {
		for _, p := range user.Permissions {
			if f(web.Permission(p.Name)) {
				return true
			}
		}
	}

	// Next, check the user's roles for the permission.
	if len(user.Roles) != 0 {
		for _, r := range user.Roles {
			for _, p := range r.Permissions {
				if f(web.Permission(p.Name)) {
					return true
				}
			}
		}
	}

	// Finally, check the user's groups for the permission.
	if len(user.Groups) != 0 {
		for _, g := range user.Groups {
			for _, r := range g.Roles {
				for _, p := range r.Permissions {
					// of the form resource:action
					if f(web.Permission(p.Name)) {
						return true
					}
				}
			}
		}
	}

	return false
}

func UserIsSuper(user *User) bool {
	return userHasPermission(user, func(permission web.Permission) bool {
		return permission == AdminPermission
	})
}

func UserHasWebLoginPermission(user *User) bool {
	return userHasPermission(user, func(permission web.Permission) bool {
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

func FlattenRole(role *RBACRole) string {
	items := make([]string, 0, len(role.Permissions))

	resourceMap := make(map[string][]string)

	for _, p := range role.Permissions {
		resource, action, _ := strings.Cut(p.Name, ":")

		resourceMap[resource] = append(resourceMap[resource], action)
	}

	// need keys sorted for consistent output
	// sorted keys
	for _, resource := range slices.Sorted(maps.Keys(resourceMap)) {
		actions := resourceMap[resource]
		slices.Sort(actions)
		items = append(items, resource+":"+strings.Join(actions, ","))
	}

	// sort
	slices.Sort(items)

	return role.Name + "::" + strings.Join(items, ",")
}

// FlattenRoles converts a slice of RolePermissions to a flat slice of strings
// in the format "role:permission"
func FlattenRoles(roles []*RBACRole) string {
	ret := make([]string, 0, len(roles)*2)

	for _, rp := range roles {
		ret = append(ret, FlattenRole(rp))
	}

	slices.Sort(ret)

	return strings.Join(ret, ",")
}

// func FormatPermission(permission string) string {
// 	return fmt.Sprintf("%s:%s", permission.Resource, permission.Action)
// }

// Get a sorted list of unique permissions from a list of roles
func RolesToPermissions(roles []*RBACRole) []web.Permission {
	permissionSet := collections.NewSet[web.Permission]()

	for _, rp := range roles {
		for _, p := range rp.Permissions {
			permissionSet.Add(web.Permission(p.Name))
		}
	}

	return collections.SortedKeys(permissionSet)
}

// Returns the unique permissions for a given user object as a sorted slice of strings.
// This function is not database related and only inspects the user's in-memory group and role data.
func UserPermissions(user *User) []web.Permission {
	if user == nil {
		return nil
	}

	if len(user.Permissions) != 0 {
		permissions := collections.NewSet[web.Permission]()

		for _, p := range user.Permissions {
			permissions.Add(web.Permission(p.Name))
		}

		return collections.SortedKeys(permissions)
	}

	if len(user.Roles) != 0 {
		permissions := collections.NewSet[web.Permission]()

		for _, r := range user.Roles {
			for _, p := range r.Permissions {
				permissions.Add(web.Permission(p.Name))
			}
		}

		return collections.SortedKeys(permissions)
	}

	if len(user.Groups) != 0 {
		permissions := collections.NewSet[web.Permission]()

		for _, g := range user.Groups {
			for _, r := range g.Roles {
				for _, p := range r.Permissions {
					permissions.Add(web.Permission(p.Name))
				}
			}
		}

		return collections.SortedKeys(permissions)
	}

	return nil
}

// HasAdminPermission checks if the given permissions slice contains the admin permission.
// Primarily for use with permissions in a jwt as a quick check for admin access and
// does not check the user's roles or groups directly.
func HasAdminPermission(permissions []web.Permission) bool {
	return slices.Contains(permissions, AdminPermission)
}

// HasPermission checks if the given permissions slice contains the specified permission.
func HasWebLoginPermission(permissions []web.Permission) bool {
	return slices.Contains(permissions, WebLoginPermission)
}
