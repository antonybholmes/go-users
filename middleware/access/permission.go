package access

import (
	"encoding/json"
	"errors"
	"strings"
)

type (
	Permission struct {
		Resource string `json:"resource"`
		Action   string `json:"action"`
	}
)

func NewPermission(resource, action string) Permission {
	return Permission{
		Resource: resource,
		Action:   action,
	}
}

// String returns the string representation of the permission in the format "resource:action".
func (p *Permission) String() string {
	return p.Resource + ":" + p.Action
}

func (p *Permission) Equals(other Permission) bool {
	return p.Resource == other.Resource && p.Action == other.Action
}

// WildcardMatches checks if the permission matches another permission with possible wildcards.
func (p *Permission) WildcardMatches(other *Permission) bool {
	if other == nil {
		return false
	}

	if other.Resource == "*" || other.Action == "*" {
		return true
	}

	return false
}

// IsWildcard checks if the permission has a wildcard for either resource or action.
func (p *Permission) IsWildcard() bool {
	return p.Resource == "*" || p.Action == "*"
}

// Wildcard returns a new Permission with the same resource and a wildcard action
func (p *Permission) Wildcard() *Permission {
	return &Permission{
		Resource: p.Resource,
		Action:   "*",
	}
}

func (t *Permission) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}

	perm, err := ParsePermission(s)
	if err != nil {
		return err
	}

	*t = *perm
	return nil
}

func (t *Permission) MarshalJSON() ([]byte, error) {
	if t == nil {
		return json.Marshal("")
	}
	return json.Marshal(t.String())
}

// ParsePermission parses a permission string in the format "resource:action" into a Permission object.
func ParsePermission(s string) (*Permission, error) {
	parts := strings.SplitN(s, ":", 2)

	if len(parts) != 2 {
		return nil, errors.New("invalid permission format")
	}

	return &Permission{
		Resource: parts[0],
		Action:   parts[1],
	}, nil
}
