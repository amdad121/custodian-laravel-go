package custodian_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	custodian "github.com/amdad121/custodian-laravel-go"
)

func seeded(t *testing.T) (*custodian.Service, *custodian.RecordingDispatcher) {
	t.Helper()

	events := custodian.NewRecordingDispatcher()
	service := custodian.NewService(
		custodian.NewMemoryStore(),
		custodian.WithDispatcher(events),
	)

	ctx := context.Background()
	for _, name := range []string{"admin", "editor"} {
		if _, err := service.CreateRoleNamed(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"posts.edit", "posts.delete"} {
		if _, err := service.CreatePermissionNamed(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	if err := service.GivePermissionTo(ctx, "admin", "posts.edit", "posts.delete"); err != nil {
		t.Fatal(err)
	}
	if err := service.GivePermissionTo(ctx, "editor", "posts.edit"); err != nil {
		t.Fatal(err)
	}

	return service, events
}

func TestAssignRoleAttachesWithoutDetaching(t *testing.T) {
	ctx := context.Background()
	service, _ := seeded(t)

	if err := service.AssignRole(ctx, 1, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := service.AssignRole(ctx, 1, "editor"); err != nil {
		t.Fatal(err)
	}

	roles, err := service.RoleNames(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(roles, []string{"admin", "editor"}) {
		t.Fatalf("roles = %v", roles)
	}
}

func TestAssignRoleAcceptsNestedSlices(t *testing.T) {
	ctx := context.Background()
	service, _ := seeded(t)

	if err := service.AssignRole(ctx, 1, []string{"admin", "editor"}); err != nil {
		t.Fatal(err)
	}
	if err := service.GivePermissionTo(ctx, "admin", []string{"posts.edit", "posts.delete"}); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"admin", "editor"} {
		if has, _ := service.HasRole(ctx, 1, name); !has {
			t.Errorf("%s should be attached", name)
		}
	}
	for _, name := range []string{"posts.edit", "posts.delete"} {
		if has, _ := service.HasPermission(ctx, 1, name); !has {
			t.Errorf("%s should be granted", name)
		}
	}
}

func TestAssigningTheSameRoleTwiceIsIdempotent(t *testing.T) {
	ctx := context.Background()
	service, events := seeded(t)

	if err := service.AssignRole(ctx, 1, "admin"); err != nil {
		t.Fatal(err)
	}
	events.Clear()
	if err := service.AssignRole(ctx, 1, "admin"); err != nil {
		t.Fatal(err)
	}

	if got := events.Events(); len(got) != 0 {
		t.Fatalf("expected no events, got %v", got)
	}
}

func TestSyncRolesReplacesTheSet(t *testing.T) {
	ctx := context.Background()
	service, _ := seeded(t)

	if err := service.AssignRole(ctx, 1, "admin"); err != nil {
		t.Fatal(err)
	}
	result, err := service.SyncRoles(ctx, 1, []any{"editor"})
	if err != nil {
		t.Fatal(err)
	}

	if len(result.Attached) != 1 || len(result.Detached) != 1 {
		t.Fatalf("result = %+v", result)
	}
	if has, _ := service.HasRole(ctx, 1, "admin"); has {
		t.Fatal("admin should have been detached")
	}
	if has, _ := service.HasRole(ctx, 1, "editor"); !has {
		t.Fatal("editor should have been attached")
	}
}

func TestSyncRolesWithoutDetachingKeepsExistingRoles(t *testing.T) {
	ctx := context.Background()
	service, _ := seeded(t)

	if err := service.AssignRole(ctx, 1, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.SyncRolesWithoutDetaching(ctx, 1, []any{"editor"}); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"admin", "editor"} {
		if has, _ := service.HasRole(ctx, 1, name); !has {
			t.Fatalf("%s should still be attached", name)
		}
	}
}

func TestHasRoleMeansAnyAndEmptyListsAreFalse(t *testing.T) {
	ctx := context.Background()
	service, _ := seeded(t)

	if err := service.AssignRole(ctx, 1, "admin"); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		got  bool
		want bool
	}{
		{"has", must(service.HasRole(ctx, 1, "admin")), true},
		{"any", must(service.HasAnyRole(ctx, 1, "admin", "editor")), true},
		{"none", must(service.HasAnyRole(ctx, 1, "editor")), false},
		{"empty", must(service.HasRole(ctx, 1)), false},
		{"all-empty", must(service.HasAllRoles(ctx, 1)), false},
		{"all-one", must(service.HasAllRoles(ctx, 1, "admin")), true},
		{"all-two", must(service.HasAllRoles(ctx, 1, "admin", "editor")), false},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
}

func TestUnknownRoleNamesReturnNotFound(t *testing.T) {
	ctx := context.Background()
	service, _ := seeded(t)

	err := service.AssignRole(ctx, 1, "missing")
	if !custodian.IsNotFound(err) {
		t.Fatalf("expected NotFoundError, got %v", err)
	}
	roles, _ := service.RoleNames(ctx, 1)
	if len(roles) != 0 {
		t.Fatalf("roles = %v", roles)
	}

	if _, err := service.RevokeRole(ctx, 1, "missing"); !custodian.IsNotFound(err) {
		t.Fatalf("expected NotFoundError, got %v", err)
	}
}

func TestUnknownExplicitIDsReturnNotFound(t *testing.T) {
	ctx := context.Background()
	service, _ := seeded(t)
	if _, err := service.CreateRoleNamed(ctx, "fresh"); err != nil {
		t.Fatal(err)
	}

	// A multi-item call must resolve every ID before attaching anything.
	if err := service.AssignRole(ctx, 1, "admin", int64(999)); !custodian.IsNotFound(err) {
		t.Fatalf("role ID = %v", err)
	}
	if roles, _ := service.RoleNames(ctx, 1); len(roles) != 0 {
		t.Fatalf("roles after a failed assign = %v", roles)
	}

	if err := service.GivePermissionTo(ctx, "fresh", "posts.edit", int64(999)); !custodian.IsNotFound(err) {
		t.Fatalf("permission ID = %v", err)
	}
	if permissions, _ := service.RolePermissions(ctx, "fresh"); len(permissions) != 0 {
		t.Fatalf("permissions after a failed grant = %v", permissions)
	}

	store := custodian.NewMemoryStore()
	if _, err := store.AttachRole(ctx, 1, 999); !custodian.IsNotFound(err) {
		t.Fatalf("store AttachRole = %v", err)
	}
}

func TestUnsupportedIdentifierReturnsError(t *testing.T) {
	ctx := context.Background()
	service := custodian.NewService(custodian.NewMemoryStore())

	if _, err := service.ResolveRole(ctx, 3.14); !errors.Is(err, custodian.ErrUnsupportedIdentifier) {
		t.Fatalf("float identifier = %v", err)
	}
	if _, err := service.ResolveRole(ctx, (*custodian.Role)(nil)); !errors.Is(err, custodian.ErrUnsupportedIdentifier) {
		t.Fatalf("nil role identifier = %v", err)
	}
	if _, err := custodian.Any(nil); !errors.Is(err, custodian.ErrUnsupportedIdentifier) {
		t.Fatalf("Any(nil) = %v", err)
	}
}

func TestPermissionBatchChecks(t *testing.T) {
	ctx := context.Background()
	service, _ := seeded(t)
	if err := service.AssignRole(ctx, 1, "editor"); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		got  bool
		want bool
	}{
		{"any-one", must(service.HasAnyPermission(ctx, 1, "posts.delete", "posts.edit")), true},
		{"any-none", must(service.HasAnyPermission(ctx, 1, "posts.delete")), false},
		{"all-one", must(service.HasAllPermissions(ctx, 1, "posts.edit")), true},
		{"all-missing", must(service.HasAllPermissions(ctx, 1, "posts.edit", "posts.delete")), false},
		{"any-empty", must(service.HasAnyPermission(ctx, 1)), false},
		{"all-empty", must(service.HasAllPermissions(ctx, 1)), false},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
}

func TestByGroupIsASCIICaseInsensitive(t *testing.T) {
	ctx := context.Background()
	service := custodian.NewService(custodian.NewMemoryStore())
	mustPermission(t, service, "posts.edit")

	posts, err := service.PermissionsByGroup(ctx, "POSTS")
	if err != nil || len(posts) != 1 {
		t.Fatalf("posts = %v, %v", posts, err)
	}
}

func TestDuplicateErrorMentionsTheName(t *testing.T) {
	err := error(&custodian.DuplicateError{Model: "role", Name: "admin"})
	want := "A role named admin already exists"
	if err.Error() != want {
		t.Fatalf("got %q, want %q", err.Error(), want)
	}
}

func TestNumericNamesResolveAfterTheIDLookup(t *testing.T) {
	ctx := context.Background()
	service := custodian.NewService(custodian.NewMemoryStore())

	role, err := service.CreateRoleNamed(ctx, "2024")
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := service.ResolveRole(ctx, "2024")
	if err != nil {
		t.Fatal(err)
	}
	if resolved.ID != role.ID {
		t.Fatalf("resolved id = %d, want %d", resolved.ID, role.ID)
	}

	if _, err := service.CreateRoleNamed(ctx, "1e0"); err != nil {
		t.Fatal(err)
	}
	resolved, err = service.ResolveRole(ctx, "1e0")
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Name != "1e0" {
		t.Fatalf("resolved name = %q", resolved.Name)
	}
}

func TestPermissionsAreInheritedOnlyThroughRoles(t *testing.T) {
	ctx := context.Background()
	service, _ := seeded(t)

	if has, _ := service.HasPermission(ctx, 1, "posts.edit"); has {
		t.Fatal("a subject without roles has no permissions")
	}
	if err := service.AssignRole(ctx, 1, "editor"); err != nil {
		t.Fatal(err)
	}

	if has, _ := service.HasPermission(ctx, 1, "posts.edit"); !has {
		t.Fatal("editor grants posts.edit")
	}
	if has, _ := service.HasPermission(ctx, 1, "posts.delete"); has {
		t.Fatal("editor must not grant posts.delete")
	}
}

func TestWildcardPermissionMatching(t *testing.T) {
	ctx := context.Background()
	service := custodian.NewService(custodian.NewMemoryStore())

	mustRole(t, service, "admin")
	mustPermission(t, service, "posts.*")
	if err := service.GivePermissionTo(ctx, "admin", "posts.*"); err != nil {
		t.Fatal(err)
	}
	if err := service.AssignRole(ctx, 1, "admin"); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"posts.edit", "posts.delete"} {
		if has, _ := service.HasPermission(ctx, 1, name); !has {
			t.Errorf("%s should match posts.*", name)
		}
	}
	for _, name := range []string{"posts", "users.edit"} {
		if has, _ := service.HasPermission(ctx, 1, name); has {
			t.Errorf("%s must not match posts.*", name)
		}
	}
}

func TestBareAndUndottedWildcards(t *testing.T) {
	ctx := context.Background()

	service := custodian.NewService(custodian.NewMemoryStore())
	mustRole(t, service, "super")
	mustPermission(t, service, "*")
	if err := service.GivePermissionTo(ctx, "super", "*"); err != nil {
		t.Fatal(err)
	}
	if err := service.AssignRole(ctx, 1, "super"); err != nil {
		t.Fatal(err)
	}
	if has, _ := service.HasPermission(ctx, 1, "anything.at.all"); !has {
		t.Fatal("* should match everything")
	}

	service = custodian.NewService(custodian.NewMemoryStore())
	mustRole(t, service, "writer")
	mustPermission(t, service, "posts*")
	if err := service.GivePermissionTo(ctx, "writer", "posts*"); err != nil {
		t.Fatal(err)
	}
	if err := service.AssignRole(ctx, 1, "writer"); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"posts": true, "posts.edit": true, "postsx": false} {
		if has, _ := service.HasPermission(ctx, 1, name); has != want {
			t.Errorf("%s = %v, want %v", name, has, want)
		}
	}
}

func TestWildcardsCanBeDisabled(t *testing.T) {
	ctx := context.Background()
	service := custodian.NewService(custodian.NewMemoryStore(), custodian.WithWildcards(false))
	mustRole(t, service, "admin")
	mustPermission(t, service, "posts.*")
	if err := service.GivePermissionTo(ctx, "admin", "posts.*"); err != nil {
		t.Fatal(err)
	}
	if err := service.AssignRole(ctx, 1, "admin"); err != nil {
		t.Fatal(err)
	}

	if has, _ := service.HasPermission(ctx, 1, "posts.*"); !has {
		t.Fatal("the literal name still matches")
	}
	if has, _ := service.HasPermission(ctx, 1, "posts.edit"); has {
		t.Fatal("wildcards are disabled")
	}
}

func TestProtectedRolesCannotBeDeleted(t *testing.T) {
	ctx := context.Background()
	service := custodian.NewService(custodian.NewMemoryStore())
	if _, err := service.CreateRole(ctx, custodian.RoleNamed("root").Protected(true)); err != nil {
		t.Fatal(err)
	}

	_, err := service.DeleteRole(ctx, "root")
	if !custodian.IsProtected(err) {
		t.Fatalf("expected ProtectedRoleError, got %v", err)
	}
	if _, err := service.ResolveRole(ctx, "root"); err != nil {
		t.Fatal("the protected role must still exist")
	}
}

func TestDeletingARoleEmitsPermissionThenRoleRevoked(t *testing.T) {
	ctx := context.Background()
	service, events := seeded(t)
	if err := service.AssignRole(ctx, 7, "admin"); err != nil {
		t.Fatal(err)
	}
	events.Clear()

	if _, err := service.DeleteRole(ctx, "admin"); err != nil {
		t.Fatal(err)
	}

	got := events.Events()
	if len(got) < 2 {
		t.Fatalf("events = %v", got)
	}
	if got[0].Type != custodian.EventPermissionRevoked {
		t.Errorf("first event = %s", got[0].Type)
	}
	if got[len(got)-1].Type != custodian.EventRoleRevoked {
		t.Errorf("last event = %s", got[len(got)-1].Type)
	}
}

func TestPermissionDerivesGroupAndWildcardButKeepsExplicitGroup(t *testing.T) {
	ctx := context.Background()
	service := custodian.NewService(custodian.NewMemoryStore())

	permission, err := service.CreatePermissionNamed(ctx, "users.create")
	if err != nil {
		t.Fatal(err)
	}
	if permission.GetGroup() != "users" || permission.IsWildcard {
		t.Fatalf("permission = %+v", permission)
	}

	wildcard, err := service.CreatePermissionNamed(ctx, "posts.*")
	if err != nil {
		t.Fatal(err)
	}
	if !wildcard.IsWildcard || wildcard.GetGroup() != "posts" {
		t.Fatalf("wildcard = %+v", wildcard)
	}

	explicit, err := service.CreatePermission(ctx, custodian.PermissionNamed("users.delete").InGroup("people"))
	if err != nil {
		t.Fatal(err)
	}
	// The stored group is preserved, but GetGroup derives from the name prefix.
	if explicit.Group == nil || *explicit.Group != "people" {
		t.Fatalf("stored group = %v", explicit.Group)
	}
	if explicit.GetGroup() != "users" {
		t.Fatalf("derived group = %q", explicit.GetGroup())
	}
}

func TestByGroupFiltersOnTheNamePrefix(t *testing.T) {
	ctx := context.Background()
	service := custodian.NewService(custodian.NewMemoryStore())
	for _, name := range []string{"posts.edit", "posts.delete", "users.edit"} {
		mustPermission(t, service, name)
	}
	if _, err := service.CreatePermission(ctx, custodian.PermissionNamed("reports.view").InGroup("posts")); err != nil {
		t.Fatal(err)
	}

	posts, err := service.PermissionsByGroup(ctx, "posts")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, permission := range posts {
		names = append(names, permission.Name)
	}
	if !slices.Equal(names, []string{"posts.delete", "posts.edit"}) {
		t.Fatalf("names = %v", names)
	}
}

func TestGateBeforeAbstainsAndPassesSuperAdmin(t *testing.T) {
	ctx := context.Background()
	service, _ := seeded(t)
	if err := service.AssignRole(ctx, 1, "admin"); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		ability   string
		arguments int
		decided   bool
		granted   bool
	}{
		{"posts.edit", 0, true, true},
		{"admin", 0, true, true},
		{"unknown", 0, false, false},
		{"posts.edit", 1, false, false},
	}
	for _, c := range cases {
		granted, decided, err := service.GateBefore(ctx, 1, c.ability, c.arguments)
		if err != nil {
			t.Fatal(err)
		}
		if granted != c.granted || decided != c.decided {
			t.Errorf("%s/%d = (%v,%v), want (%v,%v)", c.ability, c.arguments, granted, decided, c.granted, c.decided)
		}
	}

	super := custodian.NewService(custodian.NewMemoryStore())
	mustRole(t, super, "super")
	mustPermission(t, super, "*")
	if err := super.GivePermissionTo(ctx, "super", "*"); err != nil {
		t.Fatal(err)
	}
	if err := super.AssignRole(ctx, 1, "super"); err != nil {
		t.Fatal(err)
	}
	granted, decided, err := super.GateBefore(ctx, 1, "anything", 1)
	if err != nil {
		t.Fatal(err)
	}
	if !granted || !decided {
		t.Fatalf("super admin = (%v,%v)", granted, decided)
	}
}

func TestMiddlewareStatuses(t *testing.T) {
	ctx := context.Background()
	service, _ := seeded(t)

	err := service.Check(ctx, custodian.MiddlewareRole, 1, []string{"admin"})
	var httpError *custodian.HTTPError
	if !errors.As(err, &httpError) || httpError.Status != 403 {
		t.Fatalf("missing access = %v", err)
	}

	if err := service.AssignRole(ctx, 1, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := service.Check(ctx, custodian.MiddlewareRole, 1, []string{"admin"}); err != nil {
		t.Fatal(err)
	}
}

func TestPermissionMiddlewareRequiresAnyPermission(t *testing.T) {
	ctx := context.Background()
	service, _ := seeded(t)
	if err := service.AssignRole(ctx, 1, "editor"); err != nil {
		t.Fatal(err)
	}

	// editor holds posts.edit only; one match is enough (PHP parity).
	if err := service.Check(ctx, custodian.MiddlewarePermission, 1, []string{"posts.edit", "posts.delete"}); err != nil {
		t.Fatalf("any one permission should pass: %v", err)
	}

	err := service.Check(ctx, custodian.MiddlewarePermission, 1, []string{"users.create"})
	var httpError *custodian.HTTPError
	if !errors.As(err, &httpError) || httpError.Status != 403 {
		t.Fatalf("missing access = %v", err)
	}
}

func TestEmptyPermissionMiddlewareDenies(t *testing.T) {
	ctx := context.Background()
	service, _ := seeded(t)
	if err := service.AssignRole(ctx, 1, "admin"); err != nil {
		t.Fatal(err)
	}

	err := service.Check(ctx, custodian.MiddlewarePermission, 1, nil)
	if err == nil {
		t.Fatal("an empty permission list must not be satisfied")
	}
	var httpError *custodian.HTTPError
	if !errors.As(err, &httpError) || httpError.Status != 403 {
		t.Fatalf("error = %v", err)
	}
}

func TestParseParameters(t *testing.T) {
	got := custodian.ParseParameters("admin, editor", "writer|author", "")
	want := []string{"admin", "editor", "writer", "author"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestMatchesOne(t *testing.T) {
	cases := []struct {
		permission string
		wildcard   string
		want       bool
	}{
		{"anything", "*", true},
		{"posts.edit", "posts.*", true},
		{"posts", "posts.*", false},
		{"posts", "posts*", true},
		{"posts.edit", "posts*", true},
		{"postsx", "posts*", false},
		{"posts.edit", "posts.edit", false},
		{"anything", "**", true},
		{"posts.edit", "posts**", true},
		{"postsx", "posts**", false},
	}
	for _, c := range cases {
		if got := custodian.MatchesOne(c.permission, c.wildcard); got != c.want {
			t.Errorf("MatchesOne(%q, %q) = %v", c.permission, c.wildcard, got)
		}
	}
}

func TestRoleHasPermissionReturnsFalseForUnknownPermissions(t *testing.T) {
	ctx := context.Background()
	service, _ := seeded(t)

	has, err := service.RoleHasPermission(ctx, "admin", "missing.permission")
	if err != nil {
		t.Fatal(err)
	}
	if has {
		t.Fatal("unknown permission must not be reported as held")
	}

	has, err = service.RoleHasPermission(ctx, "admin", "posts.edit")
	if err != nil || !has {
		t.Fatalf("posts.edit = %v, %v", has, err)
	}
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}

	return value
}

func mustRole(t *testing.T, service *custodian.Service, name string) {
	t.Helper()
	if _, err := service.CreateRoleNamed(context.Background(), name); err != nil {
		t.Fatal(err)
	}
}

func mustPermission(t *testing.T, service *custodian.Service, name string) {
	t.Helper()
	if _, err := service.CreatePermissionNamed(context.Background(), name); err != nil {
		t.Fatal(err)
	}
}
