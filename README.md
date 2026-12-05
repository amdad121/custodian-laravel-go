# Custodian for Laravel Go

Roles and permissions for Laravel Go applications.

- Subjects receive permissions **only through roles**.
- Every mutation is strict: an unknown name or ID is an error, never a silent
  no-op.
- `posts.*`, `posts*`, and `*` wildcards are supported.
- Protected roles cannot be deleted.
- Audit events are dispatched only after a mutation succeeds.
- Middleware returns **401** for guests and **403** for authenticated users
  without access. All middleware accepts **any** of the listed values,
  matching the PHP package.
- Permission groups and `is_wildcard` are derived on save, while an explicit
  group is preserved.

## Install

```bash
go get github.com/amdad121/custodian-laravel-go
```

```go
import (
    laravel "go.laravel.com"
    custodian "github.com/amdad121/custodian-laravel-go"
)

app := laravel.New(laravel.Options{
    Packages: []laravel.Package{custodian.New()},
})
```

The package:

- reads `CUSTODIAN_*` variables from the environment;
- registers a `*custodian.Service` with `app.Services`;
- registers the package migrations with `app.Migrations`;
- registers the `custodian:*` commands with `app.Commands`.

Resolve the service from a context:

```go
service := laravel.ServicesOf[*custodian.Service](ctx)
```

## Configuration

| Environment variable              | Default           |
|-----------------------------------|-------------------|
| `CUSTODIAN_WILDCARD_ENABLED`      | `true`            |
| `CUSTODIAN_TABLE_ROLES`           | `roles`           |
| `CUSTODIAN_TABLE_PERMISSIONS`     | `permissions`     |
| `CUSTODIAN_TABLE_PERMISSION_ROLE` | `permission_role` |
| `CUSTODIAN_TABLE_ROLE_USER`       | `role_user`       |
| `CUSTODIAN_SUBJECT_KEY`           | `user_id`         |

Adjust them in code with `custodian.Configure`:

```go
custodian.New(custodian.Configure(func(config *custodian.Config) {
    config.WildcardEnabled = false
}))
```

## Commands

```bash
go run . custodian:create-role admin "Administrator" 1
go run . custodian:create-permission posts.edit "Edit posts" admin
go run . custodian:doctor
go run . custodian:list
```

## Authorization

Laravel Go authorizes through `auth.Ability`. Build one from the service:

```go
ability := custodian.Ability(service, func(user *models.User) int64 {
    return user.ID
}, "posts.edit")

allowed, err := auth.Can(ctx, ability)
```

`RoleAbility` and `PermissionAbility` cover the role and permission checks, and
`AbilityWithArguments` applies the `*` super-admin exception to checks that
carry arguments.

## Middleware

Middleware is attached per route:

```go
router.Get("/admin", handler).Middleware(custodian.RoleMiddleware(service, "admin"))
router.Get("/posts", handler).Middleware(custodian.PermissionMiddleware(service, "posts.edit"))
router.Get("/content", handler).Middleware(custodian.RoleOrPermissionMiddleware(service, "admin", "posts.edit"))
```

Parameters can also be parsed with `custodian.ParseParameters("admin, editor")`
when you accept comma- or pipe-separated route configuration.

## Gate semantics

`Service.GateBefore(ctx, subjectID, ability, argumentCount)` returns:

- `(true, true)` when the subject holds the permission or role;
- `(false, false)` when the check should fall through to application policies;
- `(true, true)` for a check **with arguments** only when the subject holds the
  literal `*` super-admin permission.

`Service.Check` implements the middleware rules directly.

## Standalone engine

```go
service := custodian.NewService(custodian.NewMemoryStore())

service.CreateRoleNamed(ctx, "admin")
service.CreatePermissionNamed(ctx, "posts.*")
service.GivePermissionTo(ctx, "admin", "posts.*")
service.AssignRole(ctx, 1, "admin")

has, _ := service.HasPermission(ctx, 1, "posts.edit") // true
```

`DBStore` uses `go.laravel.com/db` and the connection or transaction carried
by the context, so it works inside requests, jobs, and tests. `MemoryStore` is
available for unit tests.

## Events

```go
events := custodian.NewRecordingDispatcher()
service := custodian.NewService(store, custodian.WithDispatcher(events))
```

Implement `custodian.Dispatcher` to forward changes to an audit log or another
event system.

## Notes

- Middleware is attached per route through the exported constructors.
- Audit events go to a `Dispatcher`; implement it to forward events elsewhere.
- `custodian:create-role` accepts a numeric user ID.
- Subject, role and permission IDs are `int64`. UUID or string user keys are
  not supported; map them to integers.
- `CUSTODIAN_SUBJECT_KEY` configures the `role_user` column.
- `custodian:doctor` checks the configuration and all four tables.

## License

MIT
