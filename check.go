package custodian

import "fmt"

// MiddlewareKind selects behaviour for [Service.Check] and the HTTP middleware.
type MiddlewareKind string

const (
	// MiddlewareRole requires any one of the listed roles.
	MiddlewareRole MiddlewareKind = "role"
	// MiddlewarePermission requires any one of the listed permissions.
	MiddlewarePermission MiddlewareKind = "permission"
	// MiddlewareRoleOrPermission requires any one listed role or permission.
	MiddlewareRoleOrPermission MiddlewareKind = "role_or_permission"
)

func roleNameSet(references []any) map[string]struct{} {
	names := map[string]struct{}{}

	for _, value := range flattenReferences(references) {
		var name string
		switch v := value.(type) {
		case *Role:
			if v != nil {
				name = v.Name
			}
		case Role:
			name = v.Name
		case *Permission:
			if v != nil {
				name = v.Name
			}
		case Permission:
			name = v.Name
		case string:
			name = v
		case fmt.Stringer:
			name = v.String()
		case int:
			name = fmt.Sprint(v)
		case int64:
			name = fmt.Sprint(v)
		default:
			name = fmt.Sprint(v)
		}

		if name != "" {
			names[name] = struct{}{}
		}
	}

	return names
}

func flattenReferences(values []any) []any {
	var out []any

	for _, value := range values {
		switch v := value.(type) {
		case []any:
			out = append(out, flattenReferences(v)...)
		case []string:
			for _, item := range v {
				out = append(out, item)
			}
		case []int:
			for _, item := range v {
				out = append(out, item)
			}
		case []int32:
			for _, item := range v {
				out = append(out, item)
			}
		case []int64:
			for _, item := range v {
				out = append(out, item)
			}
		case []Identifier:
			for _, item := range v {
				out = append(out, item)
			}
		case []Role:
			for i := range v {
				out = append(out, &v[i])
			}
		case []*Role:
			for _, item := range v {
				out = append(out, item)
			}
		case []Permission:
			for i := range v {
				out = append(out, &v[i])
			}
		case []*Permission:
			for _, item := range v {
				out = append(out, item)
			}
		default:
			out = append(out, v)
		}
	}

	return out
}
