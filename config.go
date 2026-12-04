package custodian

import (
	"fmt"
	"regexp"
)

// Tables names the four tables Custodian uses.
type Tables struct {
	Roles          string
	Permissions    string
	PermissionRole string
	RoleUser       string
	// SubjectKey is the role_user column that holds the subject (user) ID.
	SubjectKey string
}

// DefaultTables returns the default table names.
func DefaultTables() Tables {
	return Tables{
		Roles:          "roles",
		Permissions:    "permissions",
		PermissionRole: "permission_role",
		RoleUser:       "role_user",
		SubjectKey:     "user_id",
	}
}

var identifierPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Validate rejects table or column names that could not be safely quoted.
func (t Tables) Validate() error {
	for name, value := range map[string]string{
		"roles":           t.Roles,
		"permissions":     t.Permissions,
		"permission_role": t.PermissionRole,
		"role_user":       t.RoleUser,
		"subject key":     t.SubjectKey,
	} {
		if !identifierPattern.MatchString(value) {
			return fmt.Errorf("custodian: invalid %s identifier %q", name, value)
		}
	}

	return nil
}

// Config controls the service and the database store.
type Config struct {
	// WildcardEnabled makes a held "posts.*" grant "posts.edit".
	WildcardEnabled bool
	// Tables names the tables and the role_user subject column.
	Tables Tables
}

// DefaultConfig returns the package defaults.
func DefaultConfig() Config {
	return Config{
		WildcardEnabled: true,
		Tables:          DefaultTables(),
	}
}

// ConfigFromEnv reads the package settings the same way the service provider
// does. The env argument may be nil, in which case only the defaults are used.
type EnvReader interface {
	String(name, fallback string) string
	Bool(name string, fallback bool) bool
}

// ConfigFromEnv builds a configuration from Laravel's env reader.
func ConfigFromEnv(env EnvReader) Config {
	config := DefaultConfig()
	if env == nil {
		return config
	}

	config.WildcardEnabled = env.Bool("CUSTODIAN_WILDCARD_ENABLED", config.WildcardEnabled)
	config.Tables.Roles = env.String("CUSTODIAN_TABLE_ROLES", config.Tables.Roles)
	config.Tables.Permissions = env.String("CUSTODIAN_TABLE_PERMISSIONS", config.Tables.Permissions)
	config.Tables.PermissionRole = env.String("CUSTODIAN_TABLE_PERMISSION_ROLE", config.Tables.PermissionRole)
	config.Tables.RoleUser = env.String("CUSTODIAN_TABLE_ROLE_USER", config.Tables.RoleUser)
	config.Tables.SubjectKey = env.String("CUSTODIAN_SUBJECT_KEY", config.Tables.SubjectKey)

	return config
}
