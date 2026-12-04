package custodian

import "context"

// SyncResult reports what a sync operation changed.
type SyncResult struct {
	Attached []int64
	Detached []int64
}

// Empty reports whether nothing changed.
func (r SyncResult) Empty() bool {
	return len(r.Attached) == 0 && len(r.Detached) == 0
}

// DeletedRole describes a deleted role and the rows a cascade removed.
type DeletedRole struct {
	Role          Role
	PermissionIDs []int64
	SubjectIDs    []int64
}

// DeletedPermission describes a deleted permission and the roles that held it.
type DeletedPermission struct {
	Permission Permission
	RoleIDs    []int64
}

// Store persists roles, permissions, and their pivot rows. All behavioural
// rules live in [Service]; a store only reads and writes rows. That keeps the
// port testable and lets any backend (SQL, an ORM, a remote API) plug in.
type Store interface {
	CreateRole(ctx context.Context, role NewRole) (Role, error)
	UpdateRole(ctx context.Context, role Role) (Role, error)
	FindRole(ctx context.Context, id int64) (*Role, error)
	FindRoleByName(ctx context.Context, name string) (*Role, error)
	Roles(ctx context.Context) ([]Role, error)
	DeleteRole(ctx context.Context, id int64) (DeletedRole, error)
	RolesByProtection(ctx context.Context, protected bool) ([]Role, error)

	CreatePermission(ctx context.Context, permission NewPermission) (Permission, error)
	UpdatePermission(ctx context.Context, permission Permission) (Permission, error)
	FindPermission(ctx context.Context, id int64) (*Permission, error)
	FindPermissionByName(ctx context.Context, name string) (*Permission, error)
	Permissions(ctx context.Context) ([]Permission, error)
	PermissionsByGroup(ctx context.Context, group string) ([]Permission, error)
	WildcardPermissions(ctx context.Context) ([]Permission, error)
	DeletePermission(ctx context.Context, id int64) (DeletedPermission, error)

	AttachRole(ctx context.Context, subjectID, roleID int64) (bool, error)
	DetachRole(ctx context.Context, subjectID, roleID int64) (bool, error)
	SyncRoles(ctx context.Context, subjectID int64, roleIDs []int64) (SyncResult, error)
	DetachAllRoles(ctx context.Context, subjectID int64) ([]int64, error)
	RoleIDsOfSubject(ctx context.Context, subjectID int64) ([]int64, error)
	RolesOfSubject(ctx context.Context, subjectID int64) ([]Role, error)
	SubjectIDsWithRole(ctx context.Context, roleID int64) ([]int64, error)

	AttachPermission(ctx context.Context, roleID, permissionID int64) (bool, error)
	DetachPermission(ctx context.Context, roleID, permissionID int64) (bool, error)
	SyncPermissions(ctx context.Context, roleID int64, permissionIDs []int64) (SyncResult, error)
	DetachAllPermissions(ctx context.Context, roleID int64) ([]int64, error)
	PermissionIDsOfRole(ctx context.Context, roleID int64) ([]int64, error)
	PermissionsOfRole(ctx context.Context, roleID int64) ([]Permission, error)
	RoleIDsOfPermission(ctx context.Context, permissionID int64) ([]int64, error)
	RoleHasPermission(ctx context.Context, roleID, permissionID int64) (bool, error)
}

// unique appends IDs that are not already present.
func unique(ids []int64) []int64 {
	seen := make(map[int64]struct{}, len(ids))
	out := make([]int64, 0, len(ids))

	for _, id := range ids {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}

	return out
}

// difference returns the IDs in a that are not in b.
func difference(a, b []int64) []int64 {
	excluded := make(map[int64]struct{}, len(b))
	for _, id := range b {
		excluded[id] = struct{}{}
	}

	out := make([]int64, 0, len(a))
	for _, id := range a {
		if _, ok := excluded[id]; !ok {
			out = append(out, id)
		}
	}

	return out
}

// syncIDs computes the changes that make current equal wanted.
func syncIDs(current, wanted []int64) SyncResult {
	return SyncResult{
		Attached: difference(wanted, current),
		Detached: difference(current, wanted),
	}
}
