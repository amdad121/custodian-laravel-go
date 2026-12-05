package custodian

import (
	"context"
	"sort"
	"strings"
	"sync"
)

// MemoryStore keeps every row in memory. It is useful in tests and for
// prototypes; data disappears when the process exits.
type MemoryStore struct {
	mu sync.RWMutex

	roles       []Role
	permissions []Permission

	nextRoleID       int64
	nextPermissionID int64

	permissionRole map[int64]map[int64]struct{}
	roleUser       map[int64]map[int64]struct{}
}

// NewMemoryStore creates an empty store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		nextRoleID:       1,
		nextPermissionID: 1,
		permissionRole:   map[int64]map[int64]struct{}{},
		roleUser:         map[int64]map[int64]struct{}{},
	}
}

func (s *MemoryStore) CreateRole(_ context.Context, role NewRole) (Role, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, existing := range s.roles {
		if existing.Name == role.Name {
			return Role{}, &DuplicateError{Model: "role", Name: role.Name}
		}
	}

	created := Role{
		ID:          s.nextRoleID,
		Name:        role.Name,
		Label:       role.Label,
		Description: role.Description,
		IsProtected: role.IsProtected,
	}
	s.nextRoleID++
	s.roles = append(s.roles, created)

	return created, nil
}

func (s *MemoryStore) UpdateRole(_ context.Context, role Role) (Role, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i, existing := range s.roles {
		if existing.ID == role.ID {
			for _, other := range s.roles {
				if other.ID != role.ID && other.Name == role.Name {
					return Role{}, &DuplicateError{Model: "role", Name: role.Name}
				}
			}
			s.roles[i] = role
			return role, nil
		}
	}

	return Role{}, &NotFoundError{Model: "role", Identifier: formatID(role.ID)}
}

func (s *MemoryStore) FindRole(_ context.Context, id int64) (*Role, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, role := range s.roles {
		if role.ID == id {
			found := role
			return &found, nil
		}
	}

	return nil, nil
}

func (s *MemoryStore) FindRoleByName(_ context.Context, name string) (*Role, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, role := range s.roles {
		if role.Name == name {
			found := role
			return &found, nil
		}
	}

	return nil, nil
}

func (s *MemoryStore) Roles(_ context.Context) ([]Role, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	roles := append([]Role(nil), s.roles...)
	sort.Slice(roles, func(i, j int) bool { return roles[i].Name < roles[j].Name })

	return roles, nil
}

func (s *MemoryStore) DeleteRole(_ context.Context, id int64) (DeletedRole, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var deleted DeletedRole

	for i, role := range s.roles {
		if role.ID != id {
			continue
		}

		deleted.Role = role
		deleted.PermissionIDs = sortedKeys(s.permissionRole[id])
		deleted.SubjectIDs = subjectsWithRole(s.roleUser, id)

		delete(s.permissionRole, id)
		for subjectID, roleIDs := range s.roleUser {
			if _, ok := roleIDs[id]; ok {
				delete(roleIDs, id)
				if len(roleIDs) == 0 {
					delete(s.roleUser, subjectID)
				}
			}
		}
		s.roles = append(s.roles[:i], s.roles[i+1:]...)

		return deleted, nil
	}

	return DeletedRole{}, &NotFoundError{Model: "role", Identifier: formatID(id)}
}

func (s *MemoryStore) RolesByProtection(_ context.Context, protected bool) ([]Role, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var roles []Role
	for _, role := range s.roles {
		if role.IsProtected == protected {
			roles = append(roles, role)
		}
	}
	sort.Slice(roles, func(i, j int) bool { return roles[i].Name < roles[j].Name })

	return roles, nil
}

func (s *MemoryStore) CreatePermission(_ context.Context, permission NewPermission) (Permission, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, existing := range s.permissions {
		if existing.Name == permission.Name {
			return Permission{}, &DuplicateError{Model: "permission", Name: permission.Name}
		}
	}

	group, wildcard := permission.normalize()
	created := Permission{
		ID:          s.nextPermissionID,
		Name:        permission.Name,
		Label:       permission.Label,
		Description: permission.Description,
		Group:       &group,
		IsWildcard:  wildcard,
	}
	s.nextPermissionID++
	s.permissions = append(s.permissions, created)

	return created, nil
}

func (s *MemoryStore) UpdatePermission(_ context.Context, permission Permission) (Permission, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i, existing := range s.permissions {
		if existing.ID != permission.ID {
			continue
		}

		for _, other := range s.permissions {
			if other.ID != permission.ID && other.Name == permission.Name {
				return Permission{}, &DuplicateError{Model: "permission", Name: permission.Name}
			}
		}

		group := permission.Group
		if group == nil || *group == "" {
			derived := permission.GroupName()
			group = &derived
		}
		permission.IsWildcard = strings.HasSuffix(permission.Name, "*")
		permission.Group = group
		s.permissions[i] = permission

		return permission, nil
	}

	return Permission{}, &NotFoundError{Model: "permission", Identifier: formatID(permission.ID)}
}

func (s *MemoryStore) FindPermission(_ context.Context, id int64) (*Permission, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, permission := range s.permissions {
		if permission.ID == id {
			found := permission
			return &found, nil
		}
	}

	return nil, nil
}

func (s *MemoryStore) FindPermissionByName(_ context.Context, name string) (*Permission, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, permission := range s.permissions {
		if permission.Name == name {
			found := permission
			return &found, nil
		}
	}

	return nil, nil
}

func (s *MemoryStore) Permissions(_ context.Context) ([]Permission, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	permissions := append([]Permission(nil), s.permissions...)
	sort.Slice(permissions, func(i, j int) bool { return permissions[i].Name < permissions[j].Name })

	return permissions, nil
}

func (s *MemoryStore) PermissionsByGroup(_ context.Context, group string) ([]Permission, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	prefix := group + "."
	var permissions []Permission
	for _, permission := range s.permissions {
		if hasPrefixASCIIFold(permission.Name, prefix) {
			permissions = append(permissions, permission)
		}
	}
	sort.Slice(permissions, func(i, j int) bool { return permissions[i].Name < permissions[j].Name })

	return permissions, nil
}

func (s *MemoryStore) WildcardPermissions(_ context.Context) ([]Permission, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var permissions []Permission
	for _, permission := range s.permissions {
		if strings.HasSuffix(permission.Name, "*") {
			permissions = append(permissions, permission)
		}
	}
	sort.Slice(permissions, func(i, j int) bool { return permissions[i].Name < permissions[j].Name })

	return permissions, nil
}

func (s *MemoryStore) DeletePermission(_ context.Context, id int64) (DeletedPermission, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var deleted DeletedPermission

	for i, permission := range s.permissions {
		if permission.ID != id {
			continue
		}

		deleted.Permission = permission
		for roleID, permissionIDs := range s.permissionRole {
			if _, ok := permissionIDs[id]; ok {
				deleted.RoleIDs = append(deleted.RoleIDs, roleID)
				delete(permissionIDs, id)
			}
		}
		sort.Slice(deleted.RoleIDs, func(i, j int) bool { return deleted.RoleIDs[i] < deleted.RoleIDs[j] })
		s.permissions = append(s.permissions[:i], s.permissions[i+1:]...)

		return deleted, nil
	}

	return DeletedPermission{}, &NotFoundError{Model: "permission", Identifier: formatID(id)}
}

func (s *MemoryStore) AttachRole(_ context.Context, subjectID, roleID int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.roleExists(roleID) {
		return false, &NotFoundError{Model: "role", Identifier: formatID(roleID)}
	}

	return addToSet(s.roleUser, subjectID, roleID), nil
}

func (s *MemoryStore) DetachRole(_ context.Context, subjectID, roleID int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return removeFromSet(s.roleUser, subjectID, roleID), nil
}

func (s *MemoryStore) SyncRoles(_ context.Context, subjectID int64, roleIDs []int64) (SyncResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	wanted := unique(roleIDs)
	for _, id := range wanted {
		if !s.roleExists(id) {
			return SyncResult{}, &NotFoundError{Model: "role", Identifier: formatID(id)}
		}
	}

	current := sortedKeys(s.roleUser[subjectID])
	result := syncIDs(current, wanted)

	for _, id := range result.Attached {
		addToSet(s.roleUser, subjectID, id)
	}
	for _, id := range result.Detached {
		removeFromSet(s.roleUser, subjectID, id)
	}

	return result, nil
}

func (s *MemoryStore) DetachAllRoles(_ context.Context, subjectID int64) ([]int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ids := sortedKeys(s.roleUser[subjectID])
	delete(s.roleUser, subjectID)

	return ids, nil
}

func (s *MemoryStore) RoleIDsOfSubject(_ context.Context, subjectID int64) ([]int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return sortedKeys(s.roleUser[subjectID]), nil
}

func (s *MemoryStore) RolesOfSubject(_ context.Context, subjectID int64) ([]Role, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var roles []Role
	for _, roleID := range sortedKeys(s.roleUser[subjectID]) {
		for _, role := range s.roles {
			if role.ID == roleID {
				roles = append(roles, role)
			}
		}
	}
	sort.Slice(roles, func(i, j int) bool { return roles[i].Name < roles[j].Name })

	return roles, nil
}

func (s *MemoryStore) SubjectIDsWithRole(_ context.Context, roleID int64) ([]int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var subjects []int64
	for subjectID, roleIDs := range s.roleUser {
		if _, ok := roleIDs[roleID]; ok {
			subjects = append(subjects, subjectID)
		}
	}
	sort.Slice(subjects, func(i, j int) bool { return subjects[i] < subjects[j] })

	return subjects, nil
}

func (s *MemoryStore) AttachPermission(_ context.Context, roleID, permissionID int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.roleExists(roleID) {
		return false, &NotFoundError{Model: "role", Identifier: formatID(roleID)}
	}
	if !s.permissionExists(permissionID) {
		return false, &NotFoundError{Model: "permission", Identifier: formatID(permissionID)}
	}

	return addToSet(s.permissionRole, roleID, permissionID), nil
}

func (s *MemoryStore) DetachPermission(_ context.Context, roleID, permissionID int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return removeFromSet(s.permissionRole, roleID, permissionID), nil
}

func (s *MemoryStore) SyncPermissions(_ context.Context, roleID int64, permissionIDs []int64) (SyncResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.roleExists(roleID) {
		return SyncResult{}, &NotFoundError{Model: "role", Identifier: formatID(roleID)}
	}
	wanted := unique(permissionIDs)
	for _, id := range wanted {
		if !s.permissionExists(id) {
			return SyncResult{}, &NotFoundError{Model: "permission", Identifier: formatID(id)}
		}
	}

	current := sortedKeys(s.permissionRole[roleID])
	result := syncIDs(current, wanted)

	for _, id := range result.Attached {
		addToSet(s.permissionRole, roleID, id)
	}
	for _, id := range result.Detached {
		removeFromSet(s.permissionRole, roleID, id)
	}

	return result, nil
}

func (s *MemoryStore) DetachAllPermissions(_ context.Context, roleID int64) ([]int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ids := sortedKeys(s.permissionRole[roleID])
	delete(s.permissionRole, roleID)

	return ids, nil
}

func (s *MemoryStore) PermissionIDsOfRole(_ context.Context, roleID int64) ([]int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return sortedKeys(s.permissionRole[roleID]), nil
}

func (s *MemoryStore) PermissionsOfRole(_ context.Context, roleID int64) ([]Permission, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var permissions []Permission
	for _, permissionID := range sortedKeys(s.permissionRole[roleID]) {
		for _, permission := range s.permissions {
			if permission.ID == permissionID {
				permissions = append(permissions, permission)
			}
		}
	}
	sort.Slice(permissions, func(i, j int) bool { return permissions[i].Name < permissions[j].Name })

	return permissions, nil
}

func (s *MemoryStore) RoleIDsOfPermission(_ context.Context, permissionID int64) ([]int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var roles []int64
	for roleID, permissionIDs := range s.permissionRole {
		if _, ok := permissionIDs[permissionID]; ok {
			roles = append(roles, roleID)
		}
	}
	sort.Slice(roles, func(i, j int) bool { return roles[i] < roles[j] })

	return roles, nil
}

func (s *MemoryStore) RoleHasPermission(_ context.Context, roleID, permissionID int64) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	_, ok := s.permissionRole[roleID][permissionID]

	return ok, nil
}

func (s *MemoryStore) roleExists(id int64) bool {
	for _, role := range s.roles {
		if role.ID == id {
			return true
		}
	}

	return false
}

func (s *MemoryStore) permissionExists(id int64) bool {
	for _, permission := range s.permissions {
		if permission.ID == id {
			return true
		}
	}

	return false
}

// hasPrefixASCIIFold matches SQLite's LIKE semantics for a group prefix:
// ASCII letters compare case-insensitively.
func hasPrefixASCIIFold(value, prefix string) bool {
	if len(value) < len(prefix) {
		return false
	}

	for i := 0; i < len(prefix); i++ {
		a, b := value[i], prefix[i]
		if 'A' <= a && a <= 'Z' {
			a += 'a' - 'A'
		}
		if 'A' <= b && b <= 'Z' {
			b += 'a' - 'A'
		}
		if a != b {
			return false
		}
	}

	return true
}

func addToSet(sets map[int64]map[int64]struct{}, owner, value int64) bool {
	if sets[owner] == nil {
		sets[owner] = map[int64]struct{}{}
	}
	if _, ok := sets[owner][value]; ok {
		return false
	}
	sets[owner][value] = struct{}{}

	return true
}

func removeFromSet(sets map[int64]map[int64]struct{}, owner, value int64) bool {
	if _, ok := sets[owner][value]; !ok {
		return false
	}
	delete(sets[owner], value)

	return true
}

// subjectsWithRole returns the subject IDs whose role set contains roleID.
func subjectsWithRole(sets map[int64]map[int64]struct{}, roleID int64) []int64 {
	var subjects []int64
	for subjectID, roleIDs := range sets {
		if _, ok := roleIDs[roleID]; ok {
			subjects = append(subjects, subjectID)
		}
	}
	sort.Slice(subjects, func(i, j int) bool { return subjects[i] < subjects[j] })

	return subjects
}

func sortedKeys(set map[int64]struct{}) []int64 {
	if len(set) == 0 {
		return nil
	}

	keys := make([]int64, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })

	return keys
}
