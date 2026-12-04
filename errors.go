package custodian

import (
	"fmt"
	"net/http"
)

// NotFoundError is returned when a role or permission identifier does not
// resolve. It is the Go equivalent of Laravel's ModelNotFoundException.
type NotFoundError struct {
	// Model is "role" or "permission".
	Model string
	// Identifier is the value that was looked up.
	Identifier string
}

func (e *NotFoundError) Error() string {
	return fmt.Sprintf("No query results for model [%s] %s", e.Model, e.Identifier)
}

// IsNotFound reports whether err is a NotFoundError.
func IsNotFound(err error) bool {
	_, ok := err.(*NotFoundError)
	return ok
}

// DuplicateError is returned when a role or permission name is already taken.
type DuplicateError struct {
	// Model is "role" or "permission".
	Model string
	// Name is the duplicate name.
	Name string
}

func (e *DuplicateError) Error() string {
	return fmt.Sprintf("A %s named already exists: %s", e.Model, e.Name)
}

// IsDuplicate reports whether err is a DuplicateError.
func IsDuplicate(err error) bool {
	_, ok := err.(*DuplicateError)
	return ok
}

// ProtectedRoleError blocks deletion of a role with IsProtected set.
type ProtectedRoleError struct {
	Name string
}

func (e *ProtectedRoleError) Error() string {
	return "Cannot delete protected role: " + e.Name
}

// IsProtected reports whether err is a ProtectedRoleError.
func IsProtected(err error) bool {
	_, ok := err.(*ProtectedRoleError)
	return ok
}

// HTTPError is an authorization failure with its HTTP status and message.
type HTTPError struct {
	Status  int
	Message string
}

func (e *HTTPError) Error() string { return e.Message }

// StatusCode implements the interface Laravel's web layer uses to pick a
// response status.
func (e *HTTPError) StatusCode() int { return e.Status }

// unauthorized builds the 401 error used for guests.
func unauthorized() *HTTPError {
	return &HTTPError{Status: http.StatusUnauthorized, Message: "Unauthenticated."}
}

// forbidden builds the 403 error used for authenticated users without access.
func forbidden(message string) *HTTPError {
	return &HTTPError{Status: http.StatusForbidden, Message: message}
}
