package custodian

import (
	"context"
	"strings"

	"go.laravel.com/auth"
)

// Ability builds a Laravel authorization ability that checks a permission or
// role for the user returned by id. Use it with auth.Can and auth.Authorize:
//
//	allowed, err := auth.Can(r, custodian.Ability(service, func(u *models.User) int64 { return u.ID }, "posts.edit"))
func Ability[U any](service *Service, id func(*U) int64, ability string) auth.Ability[U] {
	return func(ctx context.Context, user *U) error {
		if user == nil {
			return auth.Deny("Unauthenticated.")
		}

		allowed, err := service.Allows(ctx, id(user), ability)
		if err != nil {
			return err
		}

		return auth.Allow(allowed)
	}
}

// AbilityWithArguments builds the equivalent of a Gate check that carries
// arguments, such as can("update", post). Custodian deliberately leaves those
// checks to the application's policies, except for the literal "*" super-admin
// permission.
func AbilityWithArguments[U any](service *Service, id func(*U) int64, ability string) auth.Ability[U] {
	return func(ctx context.Context, user *U) error {
		if user == nil {
			return auth.Deny("Unauthenticated.")
		}

		granted, decided, err := service.GateBefore(ctx, id(user), ability, 1)
		if err != nil {
			return err
		}

		return auth.Allow(decided && granted)
	}
}

// RoleAbility builds an ability that requires one of the given roles.
func RoleAbility[U any](service *Service, id func(*U) int64, roles ...string) auth.Ability[U] {
	return func(ctx context.Context, user *U) error {
		if user == nil {
			return auth.Deny("Unauthenticated.")
		}

		for _, role := range roles {
			ok, err := service.HasRole(ctx, id(user), role)
			if err != nil {
				return err
			}
			if ok {
				return auth.Allow(true)
			}
		}

		return auth.Deny("User does not have role: " + strings.Join(roles, ", "))
	}
}

// PermissionAbility builds an ability that requires every given permission.
func PermissionAbility[U any](service *Service, id func(*U) int64, permissions ...string) auth.Ability[U] {
	return func(ctx context.Context, user *U) error {
		if user == nil {
			return auth.Deny("Unauthenticated.")
		}

		for _, permission := range permissions {
			ok, err := service.HasPermission(ctx, id(user), permission)
			if err != nil {
				return err
			}
			if !ok {
				return auth.Deny("User does not have permission: " + strings.Join(permissions, ", "))
			}
		}

		return auth.Allow(true)
	}
}
