package custodian_test

import (
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"

	custodian "github.com/amdad121/custodian-laravel-go"
)

// TestPackageBoots proves the package registers its service, migrations, and
// commands in a real Laravel Go application, and that the DB store works
// against the migrated schema.
func TestPackageBoots(t *testing.T) {
	client := laraveltest.New(
		t,
		laravel.Options{Packages: []laravel.Package{custodian.New()}, Drivers: []db.Driver{sqlite.Driver}},
		laraveltest.RefreshDatabase,
		laraveltest.Env(map[string]string{"DATABASE_URL": "sqlite::memory:"}),
	)

	ctx := client.Context()
	service := laravel.ServicesOf[*custodian.Service](ctx)

	role, err := service.CreateRoleNamed(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if role.ID == 0 {
		t.Fatal("role has no ID")
	}

	permission, err := service.CreatePermissionNamed(ctx, "posts.*")
	if err != nil {
		t.Fatal(err)
	}
	if !permission.IsWildcard || permission.GetGroup() != "posts" {
		t.Fatalf("permission = %+v", permission)
	}

	if err := service.GivePermissionTo(ctx, "admin", "posts.*"); err != nil {
		t.Fatal(err)
	}
	if err := service.AssignRole(ctx, 1, "admin"); err != nil {
		t.Fatal(err)
	}

	if has, err := service.HasPermission(ctx, 1, "posts.edit"); err != nil || !has {
		t.Fatalf("HasPermission = %v, %v", has, err)
	}

	roles, err := service.Roles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(roles) != 1 || roles[0].Name != "admin" {
		t.Fatalf("roles = %+v", roles)
	}

	permissions, err := service.Permissions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(permissions) != 1 || permissions[0].Name != "posts.*" {
		t.Fatalf("permissions = %+v", permissions)
	}

	posts, err := service.PermissionsByGroup(ctx, "POSTS")
	if err != nil || len(posts) != 1 {
		t.Fatalf("PermissionsByGroup(POSTS) = %+v, %v", posts, err)
	}
}

func TestPackageCommandsAreRegistered(t *testing.T) {
	client := laraveltest.New(
		t,
		laravel.Options{Packages: []laravel.Package{custodian.New()}, Drivers: []db.Driver{sqlite.Driver}},
		laraveltest.RefreshDatabase,
		laraveltest.Env(map[string]string{"DATABASE_URL": "sqlite::memory:"}),
	)

	client.Command("custodian:create-role admin Administrator").AssertExitCode(0)
	client.Command("custodian:create-permission posts.edit 'Edit posts' admin").AssertExitCode(0)
	client.Command("custodian:doctor").AssertExitCode(0)
}

func TestDeleteRoleCascadesInTheDatabase(t *testing.T) {
	client := laraveltest.New(
		t,
		laravel.Options{Packages: []laravel.Package{custodian.New()}, Drivers: []db.Driver{sqlite.Driver}},
		laraveltest.RefreshDatabase,
		laraveltest.Env(map[string]string{"DATABASE_URL": "sqlite::memory:"}),
	)

	ctx := client.Context()
	service := laravel.ServicesOf[*custodian.Service](ctx)

	if _, err := service.CreateRoleNamed(ctx, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreatePermissionNamed(ctx, "posts.edit"); err != nil {
		t.Fatal(err)
	}
	if err := service.GivePermissionTo(ctx, "admin", "posts.edit"); err != nil {
		t.Fatal(err)
	}
	if err := service.AssignRole(ctx, 7, "admin"); err != nil {
		t.Fatal(err)
	}

	deleted, err := service.DeleteRole(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if len(deleted.SubjectIDs) != 1 || deleted.SubjectIDs[0] != 7 {
		t.Fatalf("subject IDs = %v", deleted.SubjectIDs)
	}
	if len(deleted.PermissionIDs) != 1 {
		t.Fatalf("permission IDs = %v", deleted.PermissionIDs)
	}

	if has, err := service.HasRole(ctx, 7, "admin"); err != nil || has {
		t.Fatalf("HasRole after delete = %v, %v", has, err)
	}
}
