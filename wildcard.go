package custodian

import "strings"

// MatchesWildcard reports whether any held wildcard matches the permission.
func MatchesWildcard(permission string, held []string) bool {
	for _, wildcard := range held {
		if MatchesOne(permission, wildcard) {
			return true
		}
	}

	return false
}

// MatchesOne checks one wildcard using the package rules:
//
//   - a bare "*" matches everything;
//   - "posts.*" matches "posts.edit" but not "posts";
//   - "posts*" matches "posts" and "posts.edit" but not "postsx".
func MatchesOne(permission, wildcard string) bool {
	if !strings.HasSuffix(wildcard, "*") {
		return false
	}

	// Every trailing star is stripped, so `posts**` behaves like `posts*`.
	prefix := strings.TrimRight(wildcard, "*")

	if prefix == "" {
		return true
	}

	if strings.HasSuffix(prefix, ".") {
		return strings.HasPrefix(permission, prefix) && len(permission) > len(prefix)
	}

	return permission == prefix || strings.HasPrefix(permission, prefix+".")
}
