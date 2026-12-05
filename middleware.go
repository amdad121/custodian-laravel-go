package custodian

import (
	"strconv"
	"strings"

	"go.laravel.com/auth"
	"go.laravel.com/web"
)

// RoleMiddleware returns middleware requiring any one of the given roles.
func RoleMiddleware(service *Service, roles ...string) web.Middleware {
	return guard(service, MiddlewareRole, roles)
}

// PermissionMiddleware returns middleware requiring any one of the given
// permissions.
func PermissionMiddleware(service *Service, permissions ...string) web.Middleware {
	return guard(service, MiddlewarePermission, permissions)
}

// RoleOrPermissionMiddleware returns middleware requiring any one of the given roles or
// permissions.
func RoleOrPermissionMiddleware(service *Service, items ...string) web.Middleware {
	return guard(service, MiddlewareRoleOrPermission, items)
}

func guard(service *Service, kind MiddlewareKind, items []string) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		subject := auth.ID(r)
		if subject == "" {
			return web.Fail(unauthorized())
		}

		id, err := strconv.ParseInt(subject, 10, 64)
		if err != nil {
			return web.Fail(forbidden(deniedMessage(kind, items)))
		}

		if err := service.Check(r, kind, id, items); err != nil {
			return web.Fail(err)
		}

		return next(r)
	})
}

func deniedMessage(kind MiddlewareKind, items []string) string {
	switch kind {
	case MiddlewareRole:
		return "User does not have role: " + strings.Join(items, ", ")
	case MiddlewarePermission:
		return "User does not have permission: " + strings.Join(items, ", ")
	default:
		return "User does not have role or permission: " + strings.Join(items, ", ")
	}
}

// ParseParameters flattens comma- or pipe-separated middleware parameters.
// Empty fragments and surrounding whitespace are removed.
func ParseParameters(parameters ...string) []string {
	var items []string
	for _, parameter := range parameters {
		for _, item := range strings.FieldsFunc(parameter, func(r rune) bool { return r == ',' || r == '|' }) {
			item = strings.TrimSpace(item)
			if item != "" {
				items = append(items, item)
			}
		}
	}

	return items
}
