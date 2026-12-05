package custodian

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// MigrationsFor returns Custodian's migrations for the given table names.
//
// The package registers them automatically. Call this directly only when you
// build migrations yourself:
//
//	app.Migrations(custodian.MigrationsFor(custodian.DefaultTables())...)
func MigrationsFor(tables Tables) []db.Migration {
	return []db.Migration{
		{
			Name: "2026_01_01_000001_create_custodian_roles_table",
			Run: func(ctx context.Context) error {
				if err := tables.Validate(); err != nil {
					return err
				}

				if err := schema.Create(ctx, tables.Roles, func(table *schema.Blueprint) {
					table.ID()
					table.String("name").Unique()
					table.String("label").Nullable()
					table.Text("description").Nullable()
					table.Boolean("is_protected").Default(false)
					table.Timestamps()
				}); err != nil {
					return err
				}

				return schema.Create(ctx, tables.RoleUser, func(table *schema.Blueprint) {
					table.ForeignID("role_id").References(tables.Roles).CascadeOnDelete()
					table.BigInteger(tables.SubjectKey).Unsigned()
					table.Primary("role_id", tables.SubjectKey)
					table.Index(tables.SubjectKey)
				})
			},
		},
		{
			Name: "2026_01_01_000002_create_custodian_permissions_table",
			Run: func(ctx context.Context) error {
				if err := tables.Validate(); err != nil {
					return err
				}

				if err := schema.Create(ctx, tables.Permissions, func(table *schema.Blueprint) {
					table.ID()
					table.String("name").Unique()
					table.String("label").Nullable()
					table.Text("description").Nullable()
					table.String("group").Nullable().Index()
					table.Boolean("is_wildcard").Default(false)
					table.Timestamps()
				}); err != nil {
					return err
				}

				return schema.Create(ctx, tables.PermissionRole, func(table *schema.Blueprint) {
					table.ForeignID("permission_id").References(tables.Permissions).CascadeOnDelete()
					table.ForeignID("role_id").References(tables.Roles).CascadeOnDelete()
					table.Primary("permission_id", "role_id")
					table.Index("role_id")
				})
			},
		},
	}
}
