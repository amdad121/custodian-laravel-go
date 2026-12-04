package custodian

import (
	"fmt"
	"strconv"
)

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
// and then the name.
func Any(value any) Identifier {
	switch v := value.(type) {
	case Identifier:
		return v
	case int:
		return ID(int64(v))
	case int32:
		return ID(int64(v))
	case int64:
		return ID(v)
	case string:
		return Name(v)
	case *Role:
		return ID(v.ID)
	case Role:
		return ID(v.ID)
	case *Permission:
		return ID(v.ID)
	case Permission:
		return ID(v.ID)
	default:
		panic(fmt.Sprintf("custodian: unsupported identifier %T", value))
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
