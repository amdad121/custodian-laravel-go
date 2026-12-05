package custodian

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Service implements Custodian's role and permission behaviour on top
// of a [Store].
type Service struct {
	store  Store
	config Config
	events Dispatcher
}

// Option customizes a [Service].
type Option func(*Service)

// WithConfig replaces the runtime configuration.
func WithConfig(config Config) Option {
	return func(service *Service) { service.config = config }
}

// WithWildcards enables or disables wildcard permission matching.
func WithWildcards(enabled bool) Option {
	return func(service *Service) { service.config.WildcardEnabled = enabled }
}

// WithDispatcher installs an event dispatcher.
func WithDispatcher(dispatcher Dispatcher) Option {
	return func(service *Service) {
		if dispatcher != nil {
			service.events = dispatcher
		}
	}
}

// NewService creates a service around a store.
func NewService(store Store, options ...Option) *Service {
	service := &Service{
		store:  store,
		config: DefaultConfig(),
		events: NoDispatcher{},
	}
	for _, option := range options {
		option(service)
	}

	return service
}

// Store returns the backing store.
func (s *Service) Store() Store { return s.store }

// Config returns the current configuration.
func (s *Service) Config() Config { return s.config }

func (s *Service) emit(event Event) {
	if s.events != nil {
		s.events.Dispatch(event)
	}
}

// ---------------------------------------------------------------------------
// Roles
// ---------------------------------------------------------------------------

// CreateRole creates a role.
func (s *Service) CreateRole(ctx context.Context, role NewRole) (Role, error) {
	return s.store.CreateRole(ctx, role)
}

// CreateRoleNamed creates a role with only a name.
func (s *Service) CreateRoleNamed(ctx context.Context, name string) (Role, error) {
	return s.CreateRole(ctx, RoleNamed(name))
}

// UpdateRole updates an existing role.
func (s *Service) UpdateRole(ctx context.Context, role Role) (Role, error) {
	return s.store.UpdateRole(ctx, role)
}

// ResolveRole resolves a role by ID or name, returning a [*NotFoundError] when
// no role matches.
func (s *Service) ResolveRole(ctx context.Context, reference any) (Role, error) {
	identifier, err := Any(reference)
	if err != nil {
		return Role{}, err
	}

	if identifier.HasID {
		role, err := s.store.FindRole(ctx, identifier.ID)
		if err != nil {
			return Role{}, err
		}
		if role == nil {
			return Role{}, &NotFoundError{Model: "role", Identifier: formatID(identifier.ID)}
		}

		return *role, nil
	}

	if looksLikeID(identifier.Name) {
		if id, err := strconv.ParseInt(identifier.Name, 10, 64); err == nil {
			role, err := s.store.FindRole(ctx, id)
			if err != nil {
				return Role{}, err
			}
			if role != nil {
				return *role, nil
			}
		}
	}

	role, err := s.store.FindRoleByName(ctx, identifier.Name)
	if err != nil {
		return Role{}, err
	}
	if role == nil {
		return Role{}, &NotFoundError{Model: "role", Identifier: identifier.Name}
	}

	return *role, nil
}

// FindRole resolves a role without an error when it does not exist.
func (s *Service) FindRole(ctx context.Context, reference any) (*Role, error) {
	identifier, err := Any(reference)
	if err != nil {
		return nil, err
	}

	if identifier.HasID {
		return s.store.FindRole(ctx, identifier.ID)
	}

	if looksLikeID(identifier.Name) {
		if id, err := strconv.ParseInt(identifier.Name, 10, 64); err == nil {
			role, err := s.store.FindRole(ctx, id)
			if err != nil || role != nil {
				return role, err
			}
		}
	}

	return s.store.FindRoleByName(ctx, identifier.Name)
}

// FindRoleByName resolves a role by its unique name, without the numeric-ID
// fallback used by [Service.FindRole].
func (s *Service) FindRoleByName(ctx context.Context, name string) (*Role, error) {
	return s.store.FindRoleByName(ctx, name)
}

// Roles returns every role ordered by name.
func (s *Service) Roles(ctx context.Context) ([]Role, error) {
	return s.store.Roles(ctx)
}

// ProtectedRoles returns only protected roles.
func (s *Service) ProtectedRoles(ctx context.Context) ([]Role, error) {
	return s.store.RolesByProtection(ctx, true)
}

// UnprotectedRoles returns only unprotected roles.
func (s *Service) UnprotectedRoles(ctx context.Context) ([]Role, error) {
	return s.store.RolesByProtection(ctx, false)
}

// DeleteRole deletes a role. Protected roles are rejected, and the cascaded
// rows are reported through events after the delete succeeds.
func (s *Service) DeleteRole(ctx context.Context, reference any) (DeletedRole, error) {
	role, err := s.ResolveRole(ctx, reference)
	if err != nil {
		return DeletedRole{}, err
	}
	if role.IsProtected {
		return DeletedRole{}, &ProtectedRoleError{Name: role.Name}
	}

	deleted, err := s.store.DeleteRole(ctx, role.ID)
	if err != nil {
		return DeletedRole{}, err
	}

	if len(deleted.PermissionIDs) > 0 {
		s.emit(Event{
			Type:          EventPermissionRevoked,
			Role:          &deleted.Role,
			PermissionIDs: append([]int64(nil), deleted.PermissionIDs...),
		})
	}
	for _, subjectID := range deleted.SubjectIDs {
		s.emit(Event{
			Type:      EventRoleRevoked,
			SubjectID: subjectID,
			Role:      &deleted.Role,
			RoleIDs:   []int64{deleted.Role.ID},
		})
	}

	return deleted, nil
}

// AssignRole attaches one or more roles to a subject without detaching the
// roles it already holds. Numeric IDs are used as given; names are resolved
// strictly.
func (s *Service) AssignRole(ctx context.Context, subjectID int64, references ...any) error {
	roleIDs, err := s.roleIDs(ctx, references)
	if err != nil {
		return err
	}

	var attached []int64
	for _, roleID := range roleIDs {
		ok, err := s.store.AttachRole(ctx, subjectID, roleID)
		if err != nil {
			return err
		}
		if ok {
			attached = append(attached, roleID)
		}
	}

	if len(attached) > 0 {
		s.emit(Event{Type: EventRoleAssigned, SubjectID: subjectID, RoleIDs: attached})
	}

	return nil
}

// SyncRoles makes the subject's roles exactly the given set.
func (s *Service) SyncRoles(ctx context.Context, subjectID int64, references []any) (SyncResult, error) {
	return s.syncRoles(ctx, subjectID, references, true)
}

// SyncRolesWithoutDetaching attaches the given roles without removing others.
func (s *Service) SyncRolesWithoutDetaching(ctx context.Context, subjectID int64, references []any) (SyncResult, error) {
	return s.syncRoles(ctx, subjectID, references, false)
}

func (s *Service) syncRoles(ctx context.Context, subjectID int64, references []any, detach bool) (SyncResult, error) {
	roleIDs, err := s.roleIDs(ctx, references)
	if err != nil {
		return SyncResult{}, err
	}

	if !detach {
		result := SyncResult{}
		for _, roleID := range unique(roleIDs) {
			ok, err := s.store.AttachRole(ctx, subjectID, roleID)
			if err != nil {
				return SyncResult{}, err
			}
			if ok {
				result.Attached = append(result.Attached, roleID)
			}
		}
		if len(result.Attached) > 0 {
			s.emit(Event{Type: EventRoleAssigned, SubjectID: subjectID, RoleIDs: result.Attached})
		}

		return result, nil
	}

	result, err := s.store.SyncRoles(ctx, subjectID, roleIDs)
	if err != nil {
		return SyncResult{}, err
	}
	if len(result.Attached) > 0 {
		s.emit(Event{Type: EventRoleAssigned, SubjectID: subjectID, RoleIDs: result.Attached})
	}
	if len(result.Detached) > 0 {
		s.emit(Event{Type: EventRoleRevoked, SubjectID: subjectID, RoleIDs: result.Detached})
	}

	return result, nil
}

// RevokeRole detaches one role from a subject.
func (s *Service) RevokeRole(ctx context.Context, subjectID int64, reference any) (bool, error) {
	role, err := s.ResolveRole(ctx, reference)
	if err != nil {
		return false, err
	}

	detached, err := s.store.DetachRole(ctx, subjectID, role.ID)
	if err != nil {
		return false, err
	}
	if detached {
		s.emit(Event{
			Type:      EventRoleRevoked,
			SubjectID: subjectID,
			Role:      &role,
			RoleIDs:   []int64{role.ID},
		})
	}

	return detached, nil
}

// RevokeRoles detaches every role from a subject.
func (s *Service) RevokeRoles(ctx context.Context, subjectID int64) (int, error) {
	roleIDs, err := s.store.DetachAllRoles(ctx, subjectID)
	if err != nil {
		return 0, err
	}

	s.emit(Event{Type: EventRoleRevoked, SubjectID: subjectID, RoleIDs: roleIDs})

	return len(roleIDs), nil
}

// RoleNames returns the names of the subject's roles.
func (s *Service) RoleNames(ctx context.Context, subjectID int64) ([]string, error) {
	roles, err := s.store.RolesOfSubject(ctx, subjectID)
	if err != nil {
		return nil, err
	}

	names := make([]string, 0, len(roles))
	for _, role := range roles {
		names = append(names, role.Name)
	}

	return names, nil
}

// RoleLabels returns the subject's role labels keyed by role name, falling back
// to the name when a role has no label.
func (s *Service) RoleLabels(ctx context.Context, subjectID int64) (map[string]string, error) {
	roles, err := s.store.RolesOfSubject(ctx, subjectID)
	if err != nil {
		return nil, err
	}

	labels := make(map[string]string, len(roles))
	for _, role := range roles {
		labels[role.Name] = role.DisplayLabel()
	}

	return labels, nil
}

// HasRole reports whether the subject holds any of the given roles. Passing an
// empty list returns false.
func (s *Service) HasRole(ctx context.Context, subjectID int64, references ...any) (bool, error) {
	wanted := roleNameSet(references)
	if len(wanted) == 0 {
		return false, nil
	}

	assigned, err := s.RoleNames(ctx, subjectID)
	if err != nil {
		return false, err
	}

	for _, name := range assigned {
		if _, ok := wanted[name]; ok {
			return true, nil
		}
	}

	return false, nil
}

// HasAllRoles reports whether the subject holds every given role.
func (s *Service) HasAllRoles(ctx context.Context, subjectID int64, references ...any) (bool, error) {
	wanted := roleNameSet(references)
	if len(wanted) == 0 {
		return false, nil
	}

	assigned, err := s.RoleNames(ctx, subjectID)
	if err != nil {
		return false, err
	}

	held := make(map[string]struct{}, len(assigned))
	for _, name := range assigned {
		held[name] = struct{}{}
	}
	for name := range wanted {
		if _, ok := held[name]; !ok {
			return false, nil
		}
	}

	return true, nil
}

// HasAnyRole reports whether the subject holds at least one given role.
func (s *Service) HasAnyRole(ctx context.Context, subjectID int64, references ...any) (bool, error) {
	return s.HasRole(ctx, subjectID, references...)
}

// ---------------------------------------------------------------------------
// Permissions
// ---------------------------------------------------------------------------

// CreatePermission creates a permission. The group and wildcard flag are
// derived from the name unless a group is supplied explicitly.
func (s *Service) CreatePermission(ctx context.Context, permission NewPermission) (Permission, error) {
	return s.store.CreatePermission(ctx, permission)
}

// CreatePermissionNamed creates a permission with only a name.
func (s *Service) CreatePermissionNamed(ctx context.Context, name string) (Permission, error) {
	return s.CreatePermission(ctx, PermissionNamed(name))
}

// UpdatePermission updates an existing permission.
func (s *Service) UpdatePermission(ctx context.Context, permission Permission) (Permission, error) {
	return s.store.UpdatePermission(ctx, permission)
}

// ResolvePermission resolves a permission by ID or name, returning a
// [*NotFoundError] when no permission matches.
func (s *Service) ResolvePermission(ctx context.Context, reference any) (Permission, error) {
	identifier, err := Any(reference)
	if err != nil {
		return Permission{}, err
	}

	if identifier.HasID {
		permission, err := s.store.FindPermission(ctx, identifier.ID)
		if err != nil {
			return Permission{}, err
		}
		if permission == nil {
			return Permission{}, &NotFoundError{Model: "permission", Identifier: formatID(identifier.ID)}
		}

		return *permission, nil
	}

	if looksLikeID(identifier.Name) {
		if id, err := strconv.ParseInt(identifier.Name, 10, 64); err == nil {
			permission, err := s.store.FindPermission(ctx, id)
			if err != nil {
				return Permission{}, err
			}
			if permission != nil {
				return *permission, nil
			}
		}
	}

	permission, err := s.store.FindPermissionByName(ctx, identifier.Name)
	if err != nil {
		return Permission{}, err
	}
	if permission == nil {
		return Permission{}, &NotFoundError{Model: "permission", Identifier: identifier.Name}
	}

	return *permission, nil
}

// FindPermission resolves a permission without an error when it does not
// exist.
func (s *Service) FindPermission(ctx context.Context, reference any) (*Permission, error) {
	identifier, err := Any(reference)
	if err != nil {
		return nil, err
	}

	if identifier.HasID {
		return s.store.FindPermission(ctx, identifier.ID)
	}

	if looksLikeID(identifier.Name) {
		if id, err := strconv.ParseInt(identifier.Name, 10, 64); err == nil {
			permission, err := s.store.FindPermission(ctx, id)
			if err != nil || permission != nil {
				return permission, err
			}
		}
	}

	return s.store.FindPermissionByName(ctx, identifier.Name)
}

// FindPermissionByName resolves a permission by its unique name, without the
// numeric-ID fallback used by [Service.FindPermission].
func (s *Service) FindPermissionByName(ctx context.Context, name string) (*Permission, error) {
	return s.store.FindPermissionByName(ctx, name)
}

// Permissions returns every permission ordered by name.
func (s *Service) Permissions(ctx context.Context) ([]Permission, error) {
	return s.store.Permissions(ctx)
}

// PermissionsByGroup returns permissions whose name starts with "group.".
func (s *Service) PermissionsByGroup(ctx context.Context, group string) ([]Permission, error) {
	return s.store.PermissionsByGroup(ctx, group)
}

// WildcardPermissions returns permissions whose name ends with "*".
func (s *Service) WildcardPermissions(ctx context.Context) ([]Permission, error) {
	return s.store.WildcardPermissions(ctx)
}

// DeletePermission deletes a permission and reports every role that held it.
func (s *Service) DeletePermission(ctx context.Context, reference any) (DeletedPermission, error) {
	permission, err := s.ResolvePermission(ctx, reference)
	if err != nil {
		return DeletedPermission{}, err
	}

	deleted, err := s.store.DeletePermission(ctx, permission.ID)
	if err != nil {
		return DeletedPermission{}, err
	}

	for _, roleID := range deleted.RoleIDs {
		role, err := s.store.FindRole(ctx, roleID)
		if err != nil {
			return DeletedPermission{}, err
		}
		if role == nil {
			continue
		}
		s.emit(Event{
			Type:          EventPermissionRevoked,
			Role:          role,
			Permission:    &deleted.Permission,
			PermissionIDs: []int64{deleted.Permission.ID},
		})
	}

	return deleted, nil
}

// GivePermissionTo attaches permissions to a role.
func (s *Service) GivePermissionTo(ctx context.Context, roleReference any, references ...any) error {
	role, err := s.ResolveRole(ctx, roleReference)
	if err != nil {
		return err
	}
	permissionIDs, err := s.permissionIDs(ctx, references)
	if err != nil {
		return err
	}

	var attached []int64
	for _, permissionID := range permissionIDs {
		ok, err := s.store.AttachPermission(ctx, role.ID, permissionID)
		if err != nil {
			return err
		}
		if ok {
			attached = append(attached, permissionID)
		}
	}

	if len(attached) > 0 {
		s.emit(Event{Type: EventPermissionGranted, Role: &role, PermissionIDs: attached})
	}

	return nil
}

// SyncPermissions makes the role's permissions exactly the given set.
func (s *Service) SyncPermissions(ctx context.Context, roleReference any, references []any) (SyncResult, error) {
	role, err := s.ResolveRole(ctx, roleReference)
	if err != nil {
		return SyncResult{}, err
	}
	permissionIDs, err := s.permissionIDs(ctx, references)
	if err != nil {
		return SyncResult{}, err
	}

	result, err := s.store.SyncPermissions(ctx, role.ID, permissionIDs)
	if err != nil {
		return SyncResult{}, err
	}
	if len(result.Attached) > 0 {
		s.emit(Event{Type: EventPermissionGranted, Role: &role, PermissionIDs: result.Attached})
	}
	if len(result.Detached) > 0 {
		s.emit(Event{Type: EventPermissionRevoked, Role: &role, PermissionIDs: result.Detached})
	}

	return result, nil
}

// RevokePermissionTo detaches one permission from a role.
func (s *Service) RevokePermissionTo(ctx context.Context, roleReference any, permissionReference any) (bool, error) {
	role, err := s.ResolveRole(ctx, roleReference)
	if err != nil {
		return false, err
	}
	permission, err := s.ResolvePermission(ctx, permissionReference)
	if err != nil {
		return false, err
	}

	detached, err := s.store.DetachPermission(ctx, role.ID, permission.ID)
	if err != nil {
		return false, err
	}
	if detached {
		s.emit(Event{
			Type:          EventPermissionRevoked,
			Role:          &role,
			Permission:    &permission,
			PermissionIDs: []int64{permission.ID},
		})
	}

	return detached, nil
}

// RevokeAllPermissions detaches every permission from a role.
func (s *Service) RevokeAllPermissions(ctx context.Context, roleReference any) (int, error) {
	role, err := s.ResolveRole(ctx, roleReference)
	if err != nil {
		return 0, err
	}

	permissionIDs, err := s.store.DetachAllPermissions(ctx, role.ID)
	if err != nil {
		return 0, err
	}

	s.emit(Event{Type: EventPermissionRevoked, Role: &role, PermissionIDs: permissionIDs})

	return len(permissionIDs), nil
}

// PermissionNamesOfRole returns the names of a role's permissions.
func (s *Service) PermissionNamesOfRole(ctx context.Context, roleReference any) ([]string, error) {
	role, err := s.ResolveRole(ctx, roleReference)
	if err != nil {
		return nil, err
	}

	permissions, err := s.store.PermissionsOfRole(ctx, role.ID)
	if err != nil {
		return nil, err
	}

	names := make([]string, 0, len(permissions))
	for _, permission := range permissions {
		names = append(names, permission.Name)
	}

	return names, nil
}

// RolePermissions returns the permissions a role holds directly.
func (s *Service) RolePermissions(ctx context.Context, roleReference any) ([]Permission, error) {
	role, err := s.ResolveRole(ctx, roleReference)
	if err != nil {
		return nil, err
	}

	return s.store.PermissionsOfRole(ctx, role.ID)
}

// RoleHasPermission reports whether the role directly holds a permission.
// Unknown permissions return false rather than an error.
func (s *Service) RoleHasPermission(ctx context.Context, roleReference any, permissionReference any) (bool, error) {
	role, err := s.ResolveRole(ctx, roleReference)
	if err != nil {
		return false, err
	}
	permission, err := s.FindPermission(ctx, permissionReference)
	if err != nil || permission == nil {
		return false, err
	}

	return s.store.RoleHasPermission(ctx, role.ID, permission.ID)
}

// SubjectPermissions returns every permission the subject inherits through its
// roles, deduplicated by ID.
func (s *Service) SubjectPermissions(ctx context.Context, subjectID int64) ([]Permission, error) {
	roles, err := s.store.RolesOfSubject(ctx, subjectID)
	if err != nil {
		return nil, err
	}

	seen := map[int64]struct{}{}
	permissions := make([]Permission, 0)
	for _, role := range roles {
		rolePermissions, err := s.store.PermissionsOfRole(ctx, role.ID)
		if err != nil {
			return nil, err
		}
		for _, permission := range rolePermissions {
			if _, ok := seen[permission.ID]; ok {
				continue
			}
			seen[permission.ID] = struct{}{}
			permissions = append(permissions, permission)
		}
	}
	sort.Slice(permissions, func(i, j int) bool { return permissions[i].Name < permissions[j].Name })

	return permissions, nil
}

// PermissionNames returns the names of every permission the subject inherits
// through its roles.
func (s *Service) PermissionNames(ctx context.Context, subjectID int64) ([]string, error) {
	permissions, err := s.SubjectPermissions(ctx, subjectID)
	if err != nil {
		return nil, err
	}

	names := make([]string, 0, len(permissions))
	for _, permission := range permissions {
		names = append(names, permission.Name)
	}

	return names, nil
}

// HasPermission reports whether the subject holds a permission literally or
// through a wildcard. Wildcards are ignored when disabled in the config.
func (s *Service) HasPermission(ctx context.Context, subjectID int64, ability string) (bool, error) {
	names, err := s.PermissionNames(ctx, subjectID)
	if err != nil {
		return false, err
	}

	return permissionHeld(ability, names, s.config.WildcardEnabled), nil
}

// HasAnyPermission reports whether the subject holds at least one of the given
// permissions. Permission names are loaded once. An empty list is false.
func (s *Service) HasAnyPermission(ctx context.Context, subjectID int64, abilities ...string) (bool, error) {
	if len(abilities) == 0 {
		return false, nil
	}

	names, err := s.PermissionNames(ctx, subjectID)
	if err != nil {
		return false, err
	}

	for _, ability := range abilities {
		if permissionHeld(ability, names, s.config.WildcardEnabled) {
			return true, nil
		}
	}

	return false, nil
}

// HasAllPermissions reports whether the subject holds every one of the given
// permissions. Permission names are loaded once. An empty list is false.
func (s *Service) HasAllPermissions(ctx context.Context, subjectID int64, abilities ...string) (bool, error) {
	if len(abilities) == 0 {
		return false, nil
	}

	names, err := s.PermissionNames(ctx, subjectID)
	if err != nil {
		return false, err
	}

	for _, ability := range abilities {
		if !permissionHeld(ability, names, s.config.WildcardEnabled) {
			return false, nil
		}
	}

	return true, nil
}

// IsSuperAdmin reports whether the subject holds the literal "*" permission
// while wildcards are enabled.
func (s *Service) IsSuperAdmin(ctx context.Context, subjectID int64) (bool, error) {
	if !s.config.WildcardEnabled {
		return false, nil
	}

	names, err := s.PermissionNames(ctx, subjectID)
	if err != nil {
		return false, err
	}
	for _, name := range names {
		if name == "*" {
			return true, nil
		}
	}

	return false, nil
}

// GateBefore is the Go equivalent of Laravel's Gate::before hook. It reports
// whether the check is decided and, when it is, whether it is granted.
//
// Checks with arguments are left to application policies except for the
// literal "*" super-admin permission. Checks without arguments grant the
// ability when the subject holds a permission or role with that name.
func (s *Service) GateBefore(ctx context.Context, subjectID int64, ability string, arguments int) (granted, decided bool, err error) {
	if arguments > 0 {
		super, err := s.IsSuperAdmin(ctx, subjectID)
		if err != nil {
			return false, false, err
		}

		return super, super, nil
	}

	hasPermission, err := s.HasPermission(ctx, subjectID, ability)
	if err != nil {
		return false, false, err
	}
	hasRole, err := s.HasRole(ctx, subjectID, ability)
	if err != nil {
		return false, false, err
	}
	if hasPermission || hasRole {
		return true, true, nil
	}

	return false, false, nil
}

// Allows reports whether the subject is granted an ability. An abstaining
// gate denies.
func (s *Service) Allows(ctx context.Context, subjectID int64, ability string) (bool, error) {
	granted, decided, err := s.GateBefore(ctx, subjectID, ability, 0)
	if err != nil {
		return false, err
	}

	return decided && granted, nil
}

// Authorize requires an ability and returns a 403 [*HTTPError] otherwise.
func (s *Service) Authorize(ctx context.Context, subjectID int64, ability string) error {
	allowed, err := s.Allows(ctx, subjectID, ability)
	if err != nil {
		return err
	}
	if !allowed {
		return forbidden("User does not have permission: " + ability)
	}

	return nil
}

// AuthorizeAny requires at least one of the given abilities.
func (s *Service) AuthorizeAny(ctx context.Context, subjectID int64, abilities ...string) error {
	for _, ability := range abilities {
		allowed, err := s.Allows(ctx, subjectID, ability)
		if err != nil {
			return err
		}
		if allowed {
			return nil
		}
	}

	return forbidden("User does not have permission: " + strings.Join(abilities, ", "))
}

// Check runs a middleware access check. Every middleware kind requires any one
// of the listed values, matching the PHP package.
func (s *Service) Check(ctx context.Context, kind MiddlewareKind, subjectID int64, items []string) error {
	switch kind {
	case MiddlewareRole:
		ok, err := s.HasAnyRole(ctx, subjectID, items)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}

		return forbidden("User does not have role: " + strings.Join(items, ", "))
	case MiddlewarePermission:
		// An empty permission list cannot be satisfied.
		if len(items) == 0 {
			return forbidden("User does not have permission: ")
		}
		ok, err := s.HasAnyPermission(ctx, subjectID, items...)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}

		return forbidden("User does not have permission: " + strings.Join(items, ", "))
	case MiddlewareRoleOrPermission:
		ok, err := s.HasAnyRole(ctx, subjectID, items)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		ok, err = s.HasAnyPermission(ctx, subjectID, items...)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}

		return forbidden("User does not have role or permission: " + strings.Join(items, ", "))
	default:
		return fmt.Errorf("custodian: unknown middleware kind %q", kind)
	}
}

func permissionHeld(ability string, names []string, wildcardEnabled bool) bool {
	for _, name := range names {
		if name == ability {
			return true
		}
	}

	return wildcardEnabled && MatchesWildcard(ability, names)
}

func (s *Service) roleIDs(ctx context.Context, references []any) ([]int64, error) {
	references = flattenReferences(references)
	ids := make([]int64, 0, len(references))
	for _, reference := range references {
		identifier, err := Any(reference)
		if err != nil {
			return nil, err
		}
		if identifier.HasID {
			role, err := s.store.FindRole(ctx, identifier.ID)
			if err != nil {
				return nil, err
			}
			if role == nil {
				return nil, &NotFoundError{Model: "role", Identifier: formatID(identifier.ID)}
			}
			ids = append(ids, role.ID)
			continue
		}
		if looksLikeID(identifier.Name) {
			if id, err := strconv.ParseInt(identifier.Name, 10, 64); err == nil {
				role, err := s.store.FindRole(ctx, id)
				if err != nil {
					return nil, err
				}
				if role != nil {
					ids = append(ids, role.ID)
					continue
				}
			}
		}
		role, err := s.ResolveRole(ctx, identifier)
		if err != nil {
			return nil, err
		}
		ids = append(ids, role.ID)
	}

	return ids, nil
}

func (s *Service) permissionIDs(ctx context.Context, references []any) ([]int64, error) {
	references = flattenReferences(references)
	ids := make([]int64, 0, len(references))
	for _, reference := range references {
		identifier, err := Any(reference)
		if err != nil {
			return nil, err
		}
		if identifier.HasID {
			permission, err := s.store.FindPermission(ctx, identifier.ID)
			if err != nil {
				return nil, err
			}
			if permission == nil {
				return nil, &NotFoundError{Model: "permission", Identifier: formatID(identifier.ID)}
			}
			ids = append(ids, permission.ID)
			continue
		}
		if looksLikeID(identifier.Name) {
			if id, err := strconv.ParseInt(identifier.Name, 10, 64); err == nil {
				permission, err := s.store.FindPermission(ctx, id)
				if err != nil {
					return nil, err
				}
				if permission != nil {
					ids = append(ids, permission.ID)
					continue
				}
			}
		}
		permission, err := s.ResolvePermission(ctx, identifier)
		if err != nil {
			return nil, err
		}
		ids = append(ids, permission.ID)
	}

	return ids, nil
}
