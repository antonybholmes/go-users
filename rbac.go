package users

import (
	"maps"
	"slices"
	"strings"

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
		Permissions []*RBACPermission `json:"permissions,omitempty,omitzero"`
	}

	RBACGroup struct {
		RBACEntity
		Roles []*RBACRole `json:"roles,omitempty,omitzero"`
	}

	AccessControl struct {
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
func userHasPermission(ac *AccessControl, f func(permission string) bool) bool {
	if ac == nil {
		return false
	}

	// If user has direct permissions, check them first.
	if len(ac.Permissions) != 0 {
		for _, p := range ac.Permissions {
			if f(p.Name) {
				return true
			}
		}
	}

	// Next, check the user's roles for the permission.
	if len(ac.Roles) != 0 {
		for _, r := range ac.Roles {
			for _, p := range r.Permissions {
				if f(p.Name) {
					return true
				}
			}
		}
	}

	// Finally, check the user's groups for the permission.
	if len(ac.Groups) != 0 {
		for _, g := range ac.Groups {
			for _, r := range g.Roles {
				for _, p := range r.Permissions {
					// of the form resource:action
					if f(p.Name) {
						return true
					}
				}
			}
		}
	}

	return false
}

func UserIsSuper(ac *AccessControl) bool {
	return userHasPermission(ac, func(permission string) bool {
		return permission == AdminPermission
	})
}

func UserHasWebLoginPermission(ac *AccessControl) bool {
	return userHasPermission(ac, func(permission string) bool {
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
func RolesToPermissions(roles []*RBACRole) []string {
	permissionSet := collections.NewSet[string]()

	for _, rp := range roles {
		for _, p := range rp.Permissions {
			permissionSet.Add(p.Name)
		}
	}

	return collections.SortedKeys(permissionSet)
}

// Returns the unique permission strings for a given user object as a sorted slice of strings.
// This function is typically used when converting between internal permissions and
// external representation such as strings in a jwt.
func UserPermissions(ac *AccessControl) []string {
	if ac == nil {
		return nil
	}

	if len(ac.Permissions) != 0 {
		permissions := collections.NewSet[string]()

		for _, p := range ac.Permissions {
			permissions.Add(p.Name)
		}

		return collections.SortedKeys(permissions)
	}

	if len(ac.Roles) != 0 {
		permissions := collections.NewSet[string]()

		for _, r := range ac.Roles {
			for _, p := range r.Permissions {
				permissions.Add(p.Name)
			}
		}

		return collections.SortedKeys(permissions)
	}

	if len(ac.Groups) != 0 {
		permissions := collections.NewSet[string]()

		for _, g := range ac.Groups {
			for _, r := range g.Roles {
				for _, p := range r.Permissions {
					permissions.Add(p.Name)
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
func HasAdminPermission(permissions []string) bool {
	return slices.Contains(permissions, AdminPermission)
}

// HasPermission checks if the given permissions slice contains the specified permission.
func HasWebLoginPermission(permissions []string) bool {
	return slices.Contains(permissions, WebLoginPermission)
}
