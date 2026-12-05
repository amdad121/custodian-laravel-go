package custodian

import (
	"context"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

var roleColumns = []string{"id", "name", "label", "description", "is_protected"}
var permissionColumns = []string{"id", "name", "label", "description", "group", "is_wildcard"}

// DBStore stores Custodian rows in the application's database through
// go.laravel.com/db. Every method reads the connection (or active
// transaction) from the context, so it composes with Laravel's database
// helpers.
type DBStore struct {
	config Config
}

// NewDBStore creates a store that uses the configured table names. The
// package provider validates the names; code constructing a store directly
// should call [Tables.Validate] first.
func NewDBStore(config Config) *DBStore {
	return &DBStore{config: config}
}

// Config returns the store configuration.
func (s *DBStore) Config() Config { return s.config }

// TableExists reports whether a table exists, using the connection carried by
// ctx.
func (s *DBStore) TableExists(ctx context.Context, table string) (bool, error) {
	return schema.HasTable(ctx, table)
}

func (s *DBStore) roleQuery(context.Context) *db.Query {
	return db.Table(s.config.Tables.Roles).Select(roleColumns...)
}

func (s *DBStore) permissionQuery(context.Context) *db.Query {
	return db.Table(s.config.Tables.Permissions).Select(permissionColumns...)
}

func (s *DBStore) CreateRole(ctx context.Context, role NewRole) (Role, error) {
	now := time.Now().UTC()
	id, err := db.Table(s.config.Tables.Roles).InsertGetID(ctx, db.Values{
		"name":         role.Name,
		"label":        role.Label,
		"description":  role.Description,
		"is_protected": role.IsProtected,
		"created_at":   now,
		"updated_at":   now,
	})
	if err != nil {
		return Role{}, duplicateOr("role", role.Name, err)
	}

	return s.mustFindRole(ctx, id)
}

func (s *DBStore) UpdateRole(ctx context.Context, role Role) (Role, error) {
	_, err := db.Table(s.config.Tables.Roles).
		WhereEq("id", role.ID).
		Update(ctx, db.Values{
			"name":         role.Name,
			"label":        role.Label,
			"description":  role.Description,
			"is_protected": role.IsProtected,
			"updated_at":   time.Now().UTC(),
		})
	if err != nil {
		return Role{}, duplicateOr("role", role.Name, err)
	}

	return s.mustFindRole(ctx, role.ID)
}

func (s *DBStore) FindRole(ctx context.Context, id int64) (*Role, error) {
	var roles []Role
	if err := s.roleQuery(ctx).WhereEq("id", id).GetInto(ctx, &roles); err != nil {
		return nil, err
	}
	if len(roles) == 0 {
		return nil, nil
	}

	return &roles[0], nil
}

func (s *DBStore) FindRoleByName(ctx context.Context, name string) (*Role, error) {
	var roles []Role
	if err := s.roleQuery(ctx).WhereEq("name", name).GetInto(ctx, &roles); err != nil {
		return nil, err
	}
	if len(roles) == 0 {
		return nil, nil
	}

	return &roles[0], nil
}

func (s *DBStore) Roles(ctx context.Context) ([]Role, error) {
	var roles []Role
	err := s.roleQuery(ctx).OrderBy("name").GetInto(ctx, &roles)

	return nonNil(roles), err
}

func (s *DBStore) DeleteRole(ctx context.Context, id int64) (DeletedRole, error) {
	var deleted DeletedRole

	err := db.Transaction(ctx, func(ctx context.Context) error {
		role, err := s.FindRole(ctx, id)
		if err != nil {
			return err
		}
		if role == nil {
			return &NotFoundError{Model: "role", Identifier: formatID(id)}
		}

		permissionIDs, err := s.PermissionIDsOfRole(ctx, id)
		if err != nil {
			return err
		}
		subjectIDs, err := s.SubjectIDsWithRole(ctx, id)
		if err != nil {
			return err
		}

		if _, err := db.Table(s.config.Tables.RoleUser).WhereEq("role_id", id).Delete(ctx); err != nil {
			return err
		}
		if _, err := db.Table(s.config.Tables.PermissionRole).WhereEq("role_id", id).Delete(ctx); err != nil {
			return err
		}
		if _, err := db.Table(s.config.Tables.Roles).WhereEq("id", id).Delete(ctx); err != nil {
			return err
		}

		deleted = DeletedRole{Role: *role, PermissionIDs: permissionIDs, SubjectIDs: subjectIDs}

		return nil
	})
	if err != nil {
		return DeletedRole{}, err
	}

	return deleted, nil
}

func (s *DBStore) RolesByProtection(ctx context.Context, protected bool) ([]Role, error) {
	var roles []Role
	err := s.roleQuery(ctx).WhereEq("is_protected", protected).OrderBy("name").GetInto(ctx, &roles)

	return nonNil(roles), err
}

func (s *DBStore) CreatePermission(ctx context.Context, permission NewPermission) (Permission, error) {
	group, wildcard := permission.normalize()
	now := time.Now().UTC()

	id, err := db.Table(s.config.Tables.Permissions).InsertGetID(ctx, db.Values{
		"name":        permission.Name,
		"label":       permission.Label,
		"description": permission.Description,
		"group":       group,
		"is_wildcard": wildcard,
		"created_at":  now,
		"updated_at":  now,
	})
	if err != nil {
		return Permission{}, duplicateOr("permission", permission.Name, err)
	}

	return s.mustFindPermission(ctx, id)
}

func (s *DBStore) UpdatePermission(ctx context.Context, permission Permission) (Permission, error) {
	if permission.Group == nil || *permission.Group == "" {
		group := permission.GroupName()
		permission.Group = &group
	}
	permission.IsWildcard = strings.HasSuffix(permission.Name, "*")

	_, err := db.Table(s.config.Tables.Permissions).
		WhereEq("id", permission.ID).
		Update(ctx, db.Values{
			"name":        permission.Name,
			"label":       permission.Label,
			"description": permission.Description,
			"group":       permission.Group,
			"is_wildcard": permission.IsWildcard,
			"updated_at":  time.Now().UTC(),
		})
	if err != nil {
		return Permission{}, duplicateOr("permission", permission.Name, err)
	}

	return s.mustFindPermission(ctx, permission.ID)
}

func (s *DBStore) FindPermission(ctx context.Context, id int64) (*Permission, error) {
	var permissions []Permission
	if err := s.permissionQuery(ctx).WhereEq("id", id).GetInto(ctx, &permissions); err != nil {
		return nil, err
	}
	if len(permissions) == 0 {
		return nil, nil
	}

	return &permissions[0], nil
}

func (s *DBStore) FindPermissionByName(ctx context.Context, name string) (*Permission, error) {
	var permissions []Permission
	if err := s.permissionQuery(ctx).WhereEq("name", name).GetInto(ctx, &permissions); err != nil {
		return nil, err
	}
	if len(permissions) == 0 {
		return nil, nil
	}

	return &permissions[0], nil
}

func (s *DBStore) Permissions(ctx context.Context) ([]Permission, error) {
	var permissions []Permission
	err := s.permissionQuery(ctx).OrderBy("name").GetInto(ctx, &permissions)

	return nonNil(permissions), err
}

func (s *DBStore) PermissionsByGroup(ctx context.Context, group string) ([]Permission, error) {
	escaped := strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(group)

	var permissions []Permission
	err := s.permissionQuery(ctx).
		WhereRaw("name like ? escape '!'", escaped+".%").
		OrderBy("name").
		GetInto(ctx, &permissions)

	return nonNil(permissions), err
}

func (s *DBStore) WildcardPermissions(ctx context.Context) ([]Permission, error) {
	var permissions []Permission
	err := s.permissionQuery(ctx).WhereRaw("name like ?", "%*").OrderBy("name").GetInto(ctx, &permissions)

	return nonNil(permissions), err
}

func (s *DBStore) DeletePermission(ctx context.Context, id int64) (DeletedPermission, error) {
	var deleted DeletedPermission

	err := db.Transaction(ctx, func(ctx context.Context) error {
		permission, err := s.FindPermission(ctx, id)
		if err != nil {
			return err
		}
		if permission == nil {
			return &NotFoundError{Model: "permission", Identifier: formatID(id)}
		}

		roleIDs, err := s.RoleIDsOfPermission(ctx, id)
		if err != nil {
			return err
		}

		if _, err := db.Table(s.config.Tables.PermissionRole).WhereEq("permission_id", id).Delete(ctx); err != nil {
			return err
		}
		if _, err := db.Table(s.config.Tables.Permissions).WhereEq("id", id).Delete(ctx); err != nil {
			return err
		}

		deleted = DeletedPermission{Permission: *permission, RoleIDs: roleIDs}

		return nil
	})
	if err != nil {
		return DeletedPermission{}, err
	}

	return deleted, nil
}

func (s *DBStore) AttachRole(ctx context.Context, subjectID, roleID int64) (bool, error) {
	affected, err := db.Table(s.config.Tables.RoleUser).InsertOrIgnore(ctx, db.Values{
		s.config.Tables.SubjectKey: subjectID,
		"role_id":                  roleID,
	})

	return affected > 0, err
}

func (s *DBStore) DetachRole(ctx context.Context, subjectID, roleID int64) (bool, error) {
	affected, err := db.Table(s.config.Tables.RoleUser).
		WhereEq(s.config.Tables.SubjectKey, subjectID).
		WhereEq("role_id", roleID).
		Delete(ctx)

	return affected > 0, err
}

func (s *DBStore) SyncRoles(ctx context.Context, subjectID int64, roleIDs []int64) (SyncResult, error) {
	var result SyncResult

	err := db.Transaction(ctx, func(ctx context.Context) error {
		current, err := s.RoleIDsOfSubject(ctx, subjectID)
		if err != nil {
			return err
		}

		result = syncIDs(current, unique(roleIDs))
		for _, roleID := range result.Attached {
			if _, err := s.AttachRole(ctx, subjectID, roleID); err != nil {
				return err
			}
		}
		for _, roleID := range result.Detached {
			if _, err := s.DetachRole(ctx, subjectID, roleID); err != nil {
				return err
			}
		}

		return nil
	})
	if err != nil {
		return SyncResult{}, err
	}

	return result, nil
}

func (s *DBStore) DetachAllRoles(ctx context.Context, subjectID int64) ([]int64, error) {
	var ids []int64

	err := db.Transaction(ctx, func(ctx context.Context) error {
		var err error
		ids, err = s.RoleIDsOfSubject(ctx, subjectID)
		if err != nil {
			return err
		}
		_, err = db.Table(s.config.Tables.RoleUser).WhereEq(s.config.Tables.SubjectKey, subjectID).Delete(ctx)

		return err
	})
	if err != nil {
		return nil, err
	}

	return ids, nil
}

func (s *DBStore) RoleIDsOfSubject(ctx context.Context, subjectID int64) ([]int64, error) {
	ids, err := db.Table(s.config.Tables.RoleUser).
		WhereEq(s.config.Tables.SubjectKey, subjectID).
		Pluck[int64](ctx, "role_id")

	return ids, err
}

func (s *DBStore) RolesOfSubject(ctx context.Context, subjectID int64) ([]Role, error) {
	roles := s.config.Tables.Roles
	pivot := s.config.Tables.RoleUser

	var result []Role
	err := db.Table(pivot).
		Join(roles, pivot+".role_id", "=", roles+".id").
		WhereEq(pivot+"."+s.config.Tables.SubjectKey, subjectID).
		Select(qualify(roles, roleColumns)...).
		OrderBy(roles+".name").
		GetInto(ctx, &result)

	return nonNil(result), err
}

func (s *DBStore) SubjectIDsWithRole(ctx context.Context, roleID int64) ([]int64, error) {
	ids, err := db.Table(s.config.Tables.RoleUser).
		WhereEq("role_id", roleID).
		Pluck[int64](ctx, s.config.Tables.SubjectKey)

	return ids, err
}

func (s *DBStore) AttachPermission(ctx context.Context, roleID, permissionID int64) (bool, error) {
	affected, err := db.Table(s.config.Tables.PermissionRole).InsertOrIgnore(ctx, db.Values{
		"role_id":       roleID,
		"permission_id": permissionID,
	})

	return affected > 0, err
}

func (s *DBStore) DetachPermission(ctx context.Context, roleID, permissionID int64) (bool, error) {
	affected, err := db.Table(s.config.Tables.PermissionRole).
		WhereEq("role_id", roleID).
		WhereEq("permission_id", permissionID).
		Delete(ctx)

	return affected > 0, err
}

func (s *DBStore) SyncPermissions(ctx context.Context, roleID int64, permissionIDs []int64) (SyncResult, error) {
	var result SyncResult

	err := db.Transaction(ctx, func(ctx context.Context) error {
		current, err := s.PermissionIDsOfRole(ctx, roleID)
		if err != nil {
			return err
		}

		result = syncIDs(current, unique(permissionIDs))
		for _, permissionID := range result.Attached {
			if _, err := s.AttachPermission(ctx, roleID, permissionID); err != nil {
				return err
			}
		}
		for _, permissionID := range result.Detached {
			if _, err := s.DetachPermission(ctx, roleID, permissionID); err != nil {
				return err
			}
		}

		return nil
	})
	if err != nil {
		return SyncResult{}, err
	}

	return result, nil
}

func (s *DBStore) DetachAllPermissions(ctx context.Context, roleID int64) ([]int64, error) {
	var ids []int64

	err := db.Transaction(ctx, func(ctx context.Context) error {
		var err error
		ids, err = s.PermissionIDsOfRole(ctx, roleID)
		if err != nil {
			return err
		}
		_, err = db.Table(s.config.Tables.PermissionRole).WhereEq("role_id", roleID).Delete(ctx)

		return err
	})
	if err != nil {
		return nil, err
	}

	return ids, nil
}

func (s *DBStore) PermissionIDsOfRole(ctx context.Context, roleID int64) ([]int64, error) {
	ids, err := db.Table(s.config.Tables.PermissionRole).
		WhereEq("role_id", roleID).
		Pluck[int64](ctx, "permission_id")

	return ids, err
}

func (s *DBStore) PermissionsOfRole(ctx context.Context, roleID int64) ([]Permission, error) {
	permissions := s.config.Tables.Permissions
	pivot := s.config.Tables.PermissionRole

	var result []Permission
	err := db.Table(pivot).
		Join(permissions, pivot+".permission_id", "=", permissions+".id").
		WhereEq(pivot+".role_id", roleID).
		Select(qualify(permissions, permissionColumns)...).
		OrderBy(permissions+".name").
		GetInto(ctx, &result)

	return nonNil(result), err
}

func (s *DBStore) RoleIDsOfPermission(ctx context.Context, permissionID int64) ([]int64, error) {
	ids, err := db.Table(s.config.Tables.PermissionRole).
		WhereEq("permission_id", permissionID).
		Pluck[int64](ctx, "role_id")

	return ids, err
}

func (s *DBStore) RoleHasPermission(ctx context.Context, roleID, permissionID int64) (bool, error) {
	return db.Table(s.config.Tables.PermissionRole).
		WhereEq("role_id", roleID).
		WhereEq("permission_id", permissionID).
		Exists(ctx)
}

func (s *DBStore) mustFindRole(ctx context.Context, id int64) (Role, error) {
	role, err := s.FindRole(ctx, id)
	if err != nil {
		return Role{}, err
	}
	if role == nil {
		return Role{}, &NotFoundError{Model: "role", Identifier: formatID(id)}
	}

	return *role, nil
}

func (s *DBStore) mustFindPermission(ctx context.Context, id int64) (Permission, error) {
	permission, err := s.FindPermission(ctx, id)
	if err != nil {
		return Permission{}, err
	}
	if permission == nil {
		return Permission{}, &NotFoundError{Model: "permission", Identifier: formatID(id)}
	}

	return *permission, nil
}

func duplicateOr(model, name string, err error) error {
	if db.FailureOf(err) == db.UniqueViolation {
		return &DuplicateError{Model: model, Name: name}
	}

	return err
}

func nonNil[T any](values []T) []T {
	if values == nil {
		return []T{}
	}

	return values
}

func qualify(table string, columns []string) []string {
	out := make([]string, len(columns))
	for i, column := range columns {
		out[i] = table + "." + column
	}

	return out
}

func formatID(id int64) string {
	return strconv.FormatInt(id, 10)
}
