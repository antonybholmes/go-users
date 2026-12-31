package access

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"

	"github.com/antonybholmes/go-sys/collections"
	"github.com/antonybholmes/go-sys/env"
	"github.com/antonybholmes/go-users"

	"github.com/antonybholmes/go-web"

	"github.com/golang-jwt/jwt/v5"
)

type (
	MethodType string

	PermissionToken struct {
		// The type of the permission token, e.g access
		Type string `json:"type"`
		// The specific permissions associated with this token, e.g. billing:customers
		Permissions []*Permission `json:"permissions"`
	}

	AccessMethod struct {
		// The HTTP method type (GET, POST, PUT, DELETE) for this access method
		MethodTypes []MethodType `json:"types"`

		// The permission tokens required for this access method
		Tokens []*PermissionToken `json:"tokens"`
	}

	// Defines an access control rule for a specific path, methods, and token types.
	AccessRule struct {
		Version     string           `json:"version,omitempty"`
		Description string           `json:"description,omitempty"`
		Updated     string           `json:"updated,omitempty"`
		Methods     []*AccessMethod  `json:"methods"`
		Path        string           `json:"path"`
		Audience    jwt.ClaimStrings `json:"audience,omitempty"`
	}

	// The collection of all rules for the web application
	RuleSet struct {
		Version     string        `json:"version,omitempty"`
		Description string        `json:"description,omitempty"`
		Updated     string        `json:"updated,omitempty"`
		Rules       []*AccessRule `json:"rules"`
	}

	AccessRuleError struct {
		s string
	}

	Rule struct {
		Permissions collections.Set[string]
		Path        string
	}

	RuleEngine struct {
		rules         map[string]Rule
		wildcardRules map[string]map[string]Rule
	}
)

const (
	MethodGet     MethodType = http.MethodGet
	MethodPost    MethodType = http.MethodPost
	MethodPut     MethodType = http.MethodPut
	MethodDelete  MethodType = http.MethodDelete
	MethodPatch   MethodType = http.MethodPatch
	MethodOptions MethodType = http.MethodOptions
)

func NewAccessRuleError(s string) *AccessRuleError {
	return &AccessRuleError{s: s}
}

func (e *AccessRuleError) Error() string {
	return fmt.Sprintf("access rule error: %s", e.s)
}

// A rule key is a combination of method, token type, audience and path for exact matches of
// rules. We match info from the jwt and url request to find relevant rules for access control.
// For wildcard rules, the path is not included in the key
func makeExactPathRuleKey(method MethodType, tokenType string, audience jwt.ClaimStrings, path string) string {
	path = normalizePath(path)

	return makeWildcardRuleKey(method, tokenType, audience) + web.Sep + path
}

// Rules are indexed with a simple key of method|tokenType|audience for quick lookup.
func makeWildcardRuleKey(method MethodType, tokenType string, audience jwt.ClaimStrings) string {
	// if audience is empty, use wildcard to match any audience
	if len(audience) == 0 {
		audience = jwt.ClaimStrings{"*"}
	}

	// ensure consistent ordering for key generation
	sort.Strings(audience)

	return strings.ToLower(string(method) + web.Sep + tokenType + web.Sep + strings.Join(audience, ","))
}

// LoadRules loads access control rules from a JSON file.
// This will panic if the file cannot be read or parsed since
// it is assumed that the rules file is correct and present at startup.
// This must load to get the app running therefore errors are fatal so
// we don't return errors and instead log fatal on failure.
func NewRuleEngine(filename string) *RuleEngine {
	data, err := os.ReadFile(filename)
	if err != nil {
		env.Fatal().Msgf("read access rules file: %v", err)
	}

	// Load the rules from the JSON data into the RuleEngine
	var rules RuleSet
	if err := json.Unmarshal(data, &rules); err != nil {
		env.Fatal().Msgf("unmarshal access rules file: %v", err)
	}

	re := RuleEngine{
		rules:         make(map[string]Rule),
		wildcardRules: make(map[string]map[string]Rule),
	}

	for _, r := range rules.Rules {
		isExact := !strings.HasSuffix(r.Path, "/*")

		path := normalizePath(r.Path)

		// which method types does this rule apply to e.g. GET, POST etc
		for _, m := range r.Methods {
			for _, methodType := range m.MethodTypes {

				// which types of tokens are accepted for this rule
				for _, t := range m.Tokens {
					permissions := collections.NewSet[string]()

					// we must add the wildcard version of all permissions
					// so we will match to users with wildcard permissions as well
					for _, perm := range t.Permissions {
						permissions.Add(perm.String())
						permissions.Add(perm.Wildcard().String())
					}

					if isExact {
						re.rules[makeExactPathRuleKey(methodType, t.Type, r.Audience, path)] = Rule{
							Path:        path,
							Permissions: permissions,
						}
					} else {
						/// for the particular permission key keep a collection of rules
						// to match against
						key := makeWildcardRuleKey(methodType, t.Type, r.Audience)

						if re.wildcardRules[key] == nil {
							re.wildcardRules[key] = make(map[string]Rule)
						}

						re.wildcardRules[key][path] = Rule{
							Path:        path,
							Permissions: permissions,
						}
					}
				}
			}
		}
	}

	env.Info().Msgf("Loaded %d access rules from %s", len(rules.Rules), filename)

	return &re
}

// Generally avoid wildcard matches as slower to find
func (re *RuleEngine) getPermissionsFromWildcardPath(method MethodType,
	tokenType string,
	audience jwt.ClaimStrings,
	path string) (collections.Set[string], error) {
	env.Debug().Msgf("GetWildCardRoles: method=%s, tokenType=%s, path=%s", method, tokenType, path)

	key := makeWildcardRuleKey(method, tokenType, audience)

	wildCardRuleMap, ok := re.wildcardRules[key]

	if !ok {
		return nil, fmt.Errorf("no rules for token type %s for method %s for path %s", tokenType, method, path)
	}

	// best case: exact match for the path exists in the wildcard rules
	if rule, ok := wildCardRuleMap[path]; ok {
		return rule.Permissions, nil
	}

	// 3. Walk backward slash-by-slash from longest to shortest
	for i := len(path) - 1; i > 0; i-- {
		if path[i] == '/' {
			prefix := path[:i]
			if val, ok := wildCardRuleMap[prefix]; ok {
				return val.Permissions, nil
			}
		}
	}

	// 4. Fallback to root wildcard "/*" if registered
	if val, ok := wildCardRuleMap["/"]; ok {
		return val.Permissions, nil
	}

	return nil, fmt.Errorf("no wildcard rules matched for path %s", path)
}

// Get the rules for a given method, path and token. This is the core function
// that checks for matching rules based on the request and token info.
// It first checks for exact path matches and if no rules are found,
// it returns an error.
func (re *RuleEngine) getPermissionsFromExactPath(path string,
	method MethodType,
	claimType string, audience jwt.ClaimStrings) (collections.Set[string], error) {

	env.Debug().Msgf("GetExactRoles: method=%s, tokenType=%s, path=%s", method, claimType, path)

	key := makeExactPathRuleKey(method, claimType, audience, path)

	// Exact match rules, ideally all routes should be exact matches
	rule, ok := re.rules[key]

	if !ok {
		return nil, NewAccessRuleError("no rules found")
	}

	return rule.Permissions, nil
}

func (re *RuleEngine) GetRoutePermissions(path string,
	method MethodType,
	claimType string,
	audience jwt.ClaimStrings) (collections.Set[string], error) {

	path = normalizePath(path)

	rules, err := re.getPermissionsFromExactPath(path, method, claimType, audience)

	if err == nil {
		return rules, nil
	}

	// try wildcard rules if no exact match rules found
	return re.getPermissionsFromWildcardPath(method, claimType, audience, path)
}

func (re *RuleEngine) IsAccessAllowed(path string,
	method MethodType,
	claimType string,
	audience jwt.ClaimStrings,
	user *users.User) error {

	permissions := users.UserPermissions(user.AccessControl)

	// Admin has access to everything so don't need to check permissions specifically.
	if users.HasAdminPermission(permissions) {
		env.Debug().Msgf("access allowed for admin permissions %v", permissions)
		return nil
	}

	matchingPermissions, err := re.GetRoutePermissions(path, method, claimType, audience)
	if err != nil {
		return err
	}

	// route must contain at least one of the user's roles
	userPermissions := matchingPermissions.Which(permissions)
	if len(userPermissions) == 0 {
		return NewAccessRuleError("no matching roles")
	}

	env.Debug().Msgf("Access allowed for permissions %v", userPermissions)

	return nil
}

func normalizePath(path string) string {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	return strings.TrimRight(strings.TrimSuffix(strings.ToLower(path), "/*"), "/")

}
