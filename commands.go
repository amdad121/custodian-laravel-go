package custodian

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	laravel "go.laravel.com"
	"go.laravel.com/console"
)

// CreateRoleCommand implements custodian:create-role.
type CreateRoleCommand struct {
	Service *Service
}

// Name implements laravel.Command.
func (*CreateRoleCommand) Name() string { return "custodian:create-role" }

// Description implements laravel.Command.
func (*CreateRoleCommand) Description() string { return "Create a role" }

// Arguments implements laravel.Command.
func (*CreateRoleCommand) Arguments() []laravel.Argument {
	return []laravel.Argument{
		{Name: "NAME", Description: "The name of the role", Required: true},
		{Name: "LABEL", Description: "The display label"},
		{Name: "USER", Description: "ID of a user to assign the role to"},
	}
}

// Run implements laravel.Command.
func (c *CreateRoleCommand) Run(ctx context.Context, out *console.Console) error {
	args := out.Args
	if len(args) == 0 {
		return fmt.Errorf("custodian:create-role needs a role name")
	}
	role := RoleNamed(args[0])
	if len(args) > 1 && args[1] != "" {
		role = role.WithLabel(args[1])
	}

	created, err := c.Service.CreateRole(ctx, role)
	if err != nil {
		if IsDuplicate(err) {
			existing, findErr := c.Service.FindRoleByName(ctx, args[0])
			if findErr != nil {
				return findErr
			}
			if existing == nil {
				return &NotFoundError{Model: "role", Identifier: args[0]}
			}
			out.Info(fmt.Sprintf("Role already exists. ID of the role is #%d.", existing.ID))

			return c.assign(ctx, out, *existing, args)
		}

		return err
	}

	out.Success(fmt.Sprintf("Role created successfully. ID of the role is #%d.", created.ID))

	return c.assign(ctx, out, created, args)
}

func (c *CreateRoleCommand) assign(ctx context.Context, out *console.Console, role Role, args []string) error {
	if len(args) < 3 || args[2] == "" {
		return nil
	}

	userID, err := strconv.ParseInt(args[2], 10, 64)
	if err != nil {
		return fmt.Errorf("user [%s] is not a numeric ID", args[2])
	}
	if err := c.Service.AssignRole(ctx, userID, role); err != nil {
		return err
	}
	out.Info(fmt.Sprintf("Assigned to the user ID of #%d.", userID))

	return nil
}

// CreatePermissionCommand implements custodian:create-permission.
type CreatePermissionCommand struct {
	Service *Service
}

// Name implements laravel.Command.
func (*CreatePermissionCommand) Name() string { return "custodian:create-permission" }

// Description implements laravel.Command.
func (*CreatePermissionCommand) Description() string { return "Create a permission" }

// Arguments implements laravel.Command.
func (*CreatePermissionCommand) Arguments() []laravel.Argument {
	return []laravel.Argument{
		{Name: "NAME", Description: "The name of the permission", Required: true},
		{Name: "LABEL", Description: "The display label"},
		{Name: "ROLE", Description: "ID or name of a role to grant the permission to"},
	}
}

// Run implements laravel.Command.
func (c *CreatePermissionCommand) Run(ctx context.Context, out *console.Console) error {
	args := out.Args
	if len(args) == 0 {
		return fmt.Errorf("custodian:create-permission needs a permission name")
	}

	permission := PermissionNamed(args[0])
	if len(args) > 1 && args[1] != "" {
		permission = permission.WithLabel(args[1])
	}

	created, err := c.Service.CreatePermission(ctx, permission)
	if err != nil {
		if IsDuplicate(err) {
			existing, findErr := c.Service.FindPermissionByName(ctx, args[0])
			if findErr != nil {
				return findErr
			}
			if existing == nil {
				return &NotFoundError{Model: "permission", Identifier: args[0]}
			}
			out.Info(fmt.Sprintf("Permission already exists. ID of the permission is #%d.", existing.ID))

			return c.grant(ctx, out, *existing, args)
		}

		return err
	}

	out.Success(fmt.Sprintf("Permission created successfully. ID of the permission is #%d.", created.ID))

	return c.grant(ctx, out, created, args)
}

func (c *CreatePermissionCommand) grant(ctx context.Context, out *console.Console, permission Permission, args []string) error {
	if len(args) < 3 || args[2] == "" {
		return nil
	}

	role, err := c.Service.ResolveRole(ctx, args[2])
	if err != nil {
		return err
	}
	if err := c.Service.GivePermissionTo(ctx, role.ID, permission); err != nil {
		return err
	}
	out.Info(fmt.Sprintf("Permission given to the role ID of #%d.", role.ID))

	return nil
}

// DoctorCommand implements custodian:doctor, a read-only diagnostic command.
type DoctorCommand struct {
	Service *Service
}

// tableChecker is implemented by stores that can report schema state.
type tableChecker interface {
	TableExists(ctx context.Context, table string) (bool, error)
}

// Name implements laravel.Command.
func (*DoctorCommand) Name() string { return "custodian:doctor" }

// Description implements laravel.Command.
func (*DoctorCommand) Description() string { return "Check Custodian configuration and tables" }

// Run implements laravel.Command.
func (c *DoctorCommand) Run(ctx context.Context, out *console.Console) error {
	config := c.Service.Config()
	out.Info("Custodian configuration")
	out.Line(fmt.Sprintf("  wildcard.enabled: %t", config.WildcardEnabled))
	out.Line(fmt.Sprintf("  tables.roles: %s", config.Tables.Roles))
	out.Line(fmt.Sprintf("  tables.permissions: %s", config.Tables.Permissions))
	out.Line(fmt.Sprintf("  tables.permission_role: %s", config.Tables.PermissionRole))
	out.Line(fmt.Sprintf("  tables.role_user: %s", config.Tables.RoleUser))
	out.Line(fmt.Sprintf("  role_user.subject: %s", config.Tables.SubjectKey))

	if err := config.Tables.Validate(); err != nil {
		out.Error("Configuration: " + err.Error())
		return err
	}

	if checker, ok := c.Service.Store().(tableChecker); ok {
		var missing []string
		for _, table := range []struct {
			label string
			name  string
		}{
			{"roles", config.Tables.Roles},
			{"permissions", config.Tables.Permissions},
			{"permission_role", config.Tables.PermissionRole},
			{"role_user", config.Tables.RoleUser},
		} {
			exists, err := checker.TableExists(ctx, table.name)
			if err != nil {
				out.Error(fmt.Sprintf("%s table [%s]: %v", table.label, table.name, err))
				return err
			}
			if exists {
				out.Success(fmt.Sprintf("%s table [%s]: ok", table.label, table.name))
				continue
			}
			out.Error(fmt.Sprintf("%s table [%s]: missing", table.label, table.name))
			missing = append(missing, table.name)
		}
		if len(missing) > 0 {
			return fmt.Errorf("custodian: missing table(s): %s", strings.Join(missing, ", "))
		}
	} else {
		out.Info("Store is not database-backed; skipping table checks.")
	}

	roles, err := c.Service.Roles(ctx)
	if err != nil {
		out.Error("Roles table: " + err.Error())
		return err
	}
	permissions, err := c.Service.Permissions(ctx)
	if err != nil {
		out.Error("Permissions table: " + err.Error())
		return err
	}

	out.Success(fmt.Sprintf("Roles table: %d row(s)", len(roles)))
	out.Success(fmt.Sprintf("Permissions table: %d row(s)", len(permissions)))

	return nil
}

// ListCommand implements custodian:list.
type ListCommand struct {
	Service *Service
}

// Name implements laravel.Command.
func (*ListCommand) Name() string { return "custodian:list" }

// Description implements laravel.Command.
func (*ListCommand) Description() string { return "List roles and permissions" }

// Run implements laravel.Command.
func (c *ListCommand) Run(ctx context.Context, out *console.Console) error {
	roles, err := c.Service.Roles(ctx)
	if err != nil {
		return err
	}
	permissions, err := c.Service.Permissions(ctx)
	if err != nil {
		return err
	}

	roleRows := make([][]string, 0, len(roles))
	for _, role := range roles {
		protected := "no"
		if role.IsProtected {
			protected = "yes"
		}
		roleRows = append(roleRows, []string{strconv.FormatInt(role.ID, 10), role.Name, role.DisplayLabel(), protected})
	}
	out.Line("Roles")
	out.Table([]string{"ID", "NAME", "LABEL", "PROTECTED"}, roleRows)

	permissionRows := make([][]string, 0, len(permissions))
	for _, permission := range permissions {
		permissionRows = append(permissionRows, []string{
			strconv.FormatInt(permission.ID, 10),
			permission.Name,
			permission.GetGroup(),
			strconv.FormatBool(permission.IsWildcard),
		})
	}
	out.Line("Permissions")
	out.Table([]string{"ID", "NAME", "GROUP", "WILDCARD"}, permissionRows)

	return nil
}
