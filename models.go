package custodian

import (
	"strings"
)

// Role is a named collection of permissions that can be assigned to subjects.
//
// Roles are the only way a subject receives permissions.
type Role struct {
	ID          int64   `db:"id" json:"id"`
	Name        string  `db:"name" json:"name"`
	Label       *string `db:"label" json:"label,omitempty"`
	Description *string `db:"description" json:"description,omitempty"`
	IsProtected bool    `db:"is_protected" json:"is_protected"`
}

// NewRole describes a role to create.
type NewRole struct {
	Name        string
	Label       *string
	Description *string
	IsProtected bool
}

// RoleOption customizes a role created with [RoleNamed].
type RoleOption func(*NewRole)

// RoleNamed starts a role with the given name.
func RoleNamed(name string) NewRole {
	return NewRole{Name: name}
}

// WithLabel sets the display label.
func (r NewRole) WithLabel(label string) NewRole {
	r.Label = &label
	return r
}

// WithDescription sets the description.
func (r NewRole) WithDescription(description string) NewRole {
	r.Description = &description
	return r
}

// Protected marks the role as impossible to delete.
func (r NewRole) Protected(protected bool) NewRole {
	r.IsProtected = protected
	return r
}

// GetName returns the role name.
func (r *Role) GetName() string { return r.Name }

// GetLabel returns the display label.
func (r *Role) GetLabel() *string { return r.Label }

// GetDescription returns the description.
func (r *Role) GetDescription() *string { return r.Description }

// IsProtectedRole reports whether the role may be deleted.
func (r *Role) IsProtectedRole() bool { return r.IsProtected }

// DisplayLabel returns the label, falling back to the name only when the
// label is null. An empty label is preserved.
func (r *Role) DisplayLabel() string {
	if r.Label != nil {
		return *r.Label
	}

	return r.Name
}

// Permission is a single ability that a role can hold.
type Permission struct {
	ID          int64   `db:"id" json:"id"`
	Name        string  `db:"name" json:"name"`
	Label       *string `db:"label" json:"label,omitempty"`
	Description *string `db:"description" json:"description,omitempty"`
	Group       *string `db:"group" json:"group,omitempty"`
	IsWildcard  bool    `db:"is_wildcard" json:"is_wildcard"`
}

// NewPermission describes a permission to create.
type NewPermission struct {
	Name        string
	Label       *string
	Description *string
	Group       *string
}

// PermissionNamed starts a permission with the given name.
func PermissionNamed(name string) NewPermission {
	return NewPermission{Name: name}
}

// WithLabel sets the display label.
func (p NewPermission) WithLabel(label string) NewPermission {
	p.Label = &label
	return p
}

// WithDescription sets the description.
func (p NewPermission) WithDescription(description string) NewPermission {
	p.Description = &description
	return p
}

// InGroup sets an explicit group. Without one the group is derived from the
// first dotted segment of the name.
func (p NewPermission) InGroup(group string) NewPermission {
	p.Group = &group
	return p
}

// GetName returns the permission name.
func (p *Permission) GetName() string { return p.Name }

// GetLabel returns the display label.
func (p *Permission) GetLabel() *string { return p.Label }

// GetDescription returns the description.
func (p *Permission) GetDescription() *string { return p.Description }

// IsWildcardPermission reports whether the name ends with "*".
func (p *Permission) IsWildcardPermission() bool { return strings.HasSuffix(p.Name, "*") }

// GroupName derives the group from the first segment of the name.
func (p *Permission) GroupName() string {
	group, _, _ := strings.Cut(p.Name, ".")

	return group
}

// GetGroup returns the permission group derived from the first name segment.
//
// The stored group column is ignored here. Read Group when you need the
// persisted value.
func (p *Permission) GetGroup() string {
	return p.GroupName()
}

// GetType returns the action type from the final dotted segment, such as
// "read", "write", or "delete", or an empty string when it is not known.
func (p *Permission) GetType() string {
	action := p.Name
	if i := strings.LastIndex(p.Name, "."); i >= 0 {
		action = p.Name[i+1:]
	}

	if PermissionType(action).Valid() {
		return action
	}

	return ""
}

// PermissionType is a conventional permission action.
type PermissionType string

const (
	PermissionRead        PermissionType = "read"
	PermissionWrite       PermissionType = "write"
	PermissionDelete      PermissionType = "delete"
	PermissionManage      PermissionType = "manage"
	PermissionViewAny     PermissionType = "view_any"
	PermissionView        PermissionType = "view"
	PermissionCreate      PermissionType = "create"
	PermissionUpdate      PermissionType = "update"
	PermissionRestore     PermissionType = "restore"
	PermissionForceDelete PermissionType = "force_delete"
)

// Valid reports whether the action is one of the conventional types.
func (p PermissionType) Valid() bool {
	switch p {
	case PermissionRead, PermissionWrite, PermissionDelete, PermissionManage,
		PermissionViewAny, PermissionView, PermissionCreate, PermissionUpdate,
		PermissionRestore, PermissionForceDelete:
		return true
	default:
		return false
	}
}

// Label returns the human-readable action name, such as "View any".
func (p PermissionType) Label() string {
	label := strings.ReplaceAll(string(p), "_", " ")
	if label == "" {
		return ""
	}

	return strings.ToUpper(label[:1]) + label[1:]
}

// normalize applies the derived fields exactly as Permission::booted() does.
func (p *NewPermission) normalize() (group string, wildcard bool) {
	wildcard = strings.HasSuffix(p.Name, "*")
	group = p.Name
	if i := strings.Index(p.Name, "."); i >= 0 {
		group = p.Name[:i]
	}

	if p.Group != nil && *p.Group != "" {
		group = *p.Group
	}

	return group, wildcard
}
