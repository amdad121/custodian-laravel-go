package custodian

import (
	"errors"
	"fmt"
	"strconv"
)

// ErrUnsupportedIdentifier is returned (wrapped) by [Any] when a value cannot
// be used as a role or permission reference.
var ErrUnsupportedIdentifier = errors.New("custodian: unsupported identifier")

// Identifier is a role or permission reference: either a primary key or a
// unique name.
type Identifier struct {
	// ID is the primary key when HasID is true.
	ID int64
	// Name is the unique name when HasID is false.
	Name string
	// HasID distinguishes the zero ID from a name.
	HasID bool
}

// ID references a record by primary key.
func ID(id int64) Identifier { return Identifier{ID: id, HasID: true} }

// Name references a record by its unique name.
func Name(name string) Identifier { return Identifier{Name: name} }

// Any normalizes an int, int64, string, *Role, or *Permission into an
// Identifier. Numeric strings are kept as names; resolution tries the ID first
// and then the name. Unsupported values and nil model pointers return an error
// wrapping [ErrUnsupportedIdentifier].
func Any(value any) (Identifier, error) {
	switch v := value.(type) {
	case Identifier:
		return v, nil
	case int:
		return ID(int64(v)), nil
	case int32:
		return ID(int64(v)), nil
	case int64:
		return ID(v), nil
	case string:
		return Name(v), nil
	case *Role:
		if v == nil {
			return Identifier{}, fmt.Errorf("%w: nil *Role", ErrUnsupportedIdentifier)
		}

		return ID(v.ID), nil
	case Role:
		return ID(v.ID), nil
	case *Permission:
		if v == nil {
			return Identifier{}, fmt.Errorf("%w: nil *Permission", ErrUnsupportedIdentifier)
		}

		return ID(v.ID), nil
	case Permission:
		return ID(v.ID), nil
	default:
		return Identifier{}, fmt.Errorf("%w: %T", ErrUnsupportedIdentifier, value)
	}
}

func (i Identifier) String() string {
	if i.HasID {
		return strconv.FormatInt(i.ID, 10)
	}

	return i.Name
}

// looksLikeID reports whether the string is non-empty and all ASCII digits.
func looksLikeID(value string) bool {
	if value == "" {
		return false
	}

	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}

	return true
}
