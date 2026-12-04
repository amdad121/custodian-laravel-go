package custodian

import "sync"

// EventType names an audit event.
type EventType string

const (
	// EventRoleAssigned is dispatched after roles are attached to a subject.
	EventRoleAssigned EventType = "role.assigned"
	// EventRoleRevoked is dispatched after roles are detached from a subject.
	EventRoleRevoked EventType = "role.revoked"
	// EventPermissionGranted is dispatched after permissions are attached to a role.
	EventPermissionGranted EventType = "permission.granted"
	// EventPermissionRevoked is dispatched after permissions are detached from a role.
	EventPermissionRevoked EventType = "permission.revoked"
)

// Event describes a completed role or permission change. Events are dispatched
// only after the storage mutation succeeds, so a failed operation never emits
// a misleading event.
type Event struct {
	Type EventType
	// SubjectID is set for role events.
	SubjectID int64
	// Role is set for permission events, and single-role revocations.
	Role *Role
	// Permission is set for single-permission revocations.
	Permission *Permission
	// RoleIDs holds the roles attached or detached.
	RoleIDs []int64
	// PermissionIDs holds the permissions attached or detached.
	PermissionIDs []int64
}

// Dispatcher receives events. Implement it to forward changes to an audit log
// or Laravel's event system.
type Dispatcher interface {
	Dispatch(Event)
}

// DispatcherFunc adapts a function into a Dispatcher.
type DispatcherFunc func(Event)

// Dispatch calls f.
func (f DispatcherFunc) Dispatch(event Event) { f(event) }

// NoDispatcher drops every event.
type NoDispatcher struct{}

// Dispatch implements Dispatcher.
func (NoDispatcher) Dispatch(Event) {}

// RecordingDispatcher stores events in memory, useful in tests.
type RecordingDispatcher struct {
	mu     sync.Mutex
	events []Event
}

// NewRecordingDispatcher creates an empty recorder.
func NewRecordingDispatcher() *RecordingDispatcher {
	return &RecordingDispatcher{}
}

// Dispatch implements Dispatcher.
func (r *RecordingDispatcher) Dispatch(event Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

// Events returns a snapshot of every dispatched event.
func (r *RecordingDispatcher) Events() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]Event(nil), r.events...)
}

// Clear removes every recorded event.
func (r *RecordingDispatcher) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = nil
}
