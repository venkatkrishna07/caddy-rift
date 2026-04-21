package caddyrift

import (
	"errors"
	"sync"
	"sync/atomic"

	"github.com/quic-go/quic-go"
)

var (
	ErrTunnelNotDeclared = errors.New("tunnel not declared in Caddyfile")
	ErrTunnelClaimed     = errors.New("tunnel already claimed by another client")
)

type tunnelState int

const (
	stateUndeclared tunnelState = iota
	stateUnclaimed
	stateClaimed
	stateDeprecated
)

const defaultMaxVisitors = 50

// tunnel holds state for a single named tunnel.
type tunnel struct {
	Name     string
	ID       uint32
	Conn     *quic.Conn
	state    tunnelState
	visitors atomic.Int64
}

// tunnelSnapshot is a safe, lock-free copy of tunnel state for use outside the registry lock.
type tunnelSnapshot struct {
	ID          uint32
	Conn        *quic.Conn
	visitors    *atomic.Int64
	maxVisitors int64
}

func (s *tunnelSnapshot) TryAddVisitor() bool {
	if s.visitors.Add(1) > s.maxVisitors {
		s.visitors.Add(-1)
		return false
	}
	return true
}

func (s *tunnelSnapshot) VisitorDone() { s.visitors.Add(-1) }

// tunnelRegistry tracks declared tunnels (from Caddyfile) and their claim state.
type tunnelRegistry struct {
	mu      sync.RWMutex
	tunnels map[string]*tunnel
	nextID  uint32
}

func newTunnelRegistry() *tunnelRegistry {
	return &tunnelRegistry{
		tunnels: make(map[string]*tunnel),
	}
}

// declare registers a tunnel name as available for clients to claim.
func (r *tunnelRegistry) declare(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.tunnels[name]; exists {
		return
	}
	r.nextID++
	r.tunnels[name] = &tunnel{
		Name:  name,
		ID:    r.nextID,
		state: stateUnclaimed,
	}
	metricTunnelsDeclared.Inc()
}

// isDeclared reports whether a tunnel name exists in the registry.
func (r *tunnelRegistry) isDeclared(name string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.tunnels[name]
	return ok
}

// claim binds a client QUIC connection to a declared tunnel.
func (r *tunnelRegistry) claim(name string, conn *quic.Conn) (uint32, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tunnels[name]
	if !ok || t.state == stateDeprecated {
		return 0, ErrTunnelNotDeclared
	}
	if t.state == stateClaimed {
		return 0, ErrTunnelClaimed
	}
	t.Conn = conn
	t.state = stateClaimed
	return t.ID, nil
}

// release unbinds a client from a tunnel, making it available for re-claim.
func (r *tunnelRegistry) release(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tunnels[name]
	if !ok {
		return
	}
	t.Conn = nil
	if t.state == stateClaimed {
		t.state = stateUnclaimed
	}
}

// clientFor returns a snapshot of the tunnel if it's declared and claimed.
// The snapshot is safe to use outside the registry lock.
func (r *tunnelRegistry) clientFor(name string, maxVisitors int) (tunnelSnapshot, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.tunnels[name]
	if !ok || t.state != stateClaimed || t.Conn == nil {
		return tunnelSnapshot{}, false
	}
	if maxVisitors <= 0 {
		maxVisitors = defaultMaxVisitors
	}
	return tunnelSnapshot{
		ID:          t.ID,
		Conn:        t.Conn,
		visitors:    &t.visitors,
		maxVisitors: int64(maxVisitors),
	}, true
}

// status returns the current state of a tunnel by name.
func (r *tunnelRegistry) status(name string) tunnelState {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.tunnels[name]
	if !ok {
		return stateUndeclared
	}
	return t.state
}

// reconcile updates the registry to match a new set of declared tunnel names.
// Tunnels not in the declared set are removed entirely instead of lingering
// as deprecated, preventing unbounded map growth across config reloads.
func (r *tunnelRegistry) reconcile(declared map[string]struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for name, t := range r.tunnels {
		if _, keep := declared[name]; !keep {
			if t.state == stateClaimed && t.Conn != nil {
				_ = t.Conn.CloseWithError(3, "tunnel removed from config")
			}
			delete(r.tunnels, name)
		} else if t.state == stateDeprecated {
			t.state = stateUnclaimed
		}
	}
	for name := range declared {
		if _, exists := r.tunnels[name]; !exists {
			r.nextID++
			r.tunnels[name] = &tunnel{
				Name:  name,
				ID:    r.nextID,
				state: stateUnclaimed,
			}
		}
	}
	r.updateDeclaredMetric()
}

// tunnelByID returns a snapshot of the tunnel with the given ID.
func (r *tunnelRegistry) tunnelByID(id uint32) (tunnelSnapshot, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, t := range r.tunnels {
		if t.ID == id {
			return tunnelSnapshot{
				ID:       t.ID,
				Conn:     t.Conn,
				visitors: &t.visitors,
			}, true
		}
	}
	return tunnelSnapshot{}, false
}

// declaredNames returns all declared tunnel names.
func (r *tunnelRegistry) declaredNames() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.tunnels))
	for name := range r.tunnels {
		names = append(names, name)
	}
	return names
}

// --- Admin query methods (encapsulated access) ---

type tunnelInfo struct {
	Name    string `json:"name"`
	State   string `json:"state"`
	Client  string `json:"client,omitempty"`
}

func stateString(s tunnelState) string {
	switch s {
	case stateUnclaimed:
		return "unclaimed"
	case stateClaimed:
		return "claimed"
	case stateDeprecated:
		return "deprecated"
	default:
		return "unknown"
	}
}

func (r *tunnelRegistry) listTunnels() []tunnelInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make([]tunnelInfo, 0, len(r.tunnels))
	for name, t := range r.tunnels {
		info := tunnelInfo{Name: name, State: stateString(t.state)}
		if t.Conn != nil {
			info.Client = t.Conn.RemoteAddr().String()
		}
		result = append(result, info)
	}
	return result
}

type clientInfo struct {
	TunnelName string `json:"tunnel_name"`
	RemoteAddr string `json:"remote_addr"`
}

func (r *tunnelRegistry) listClients() []clientInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make([]clientInfo, 0)
	for name, t := range r.tunnels {
		if t.state != stateClaimed || t.Conn == nil {
			continue
		}
		result = append(result, clientInfo{
			TunnelName: name,
			RemoteAddr: t.Conn.RemoteAddr().String(),
		})
	}
	return result
}

func (r *tunnelRegistry) updateDeclaredMetric() {
	count := 0
	for _, t := range r.tunnels {
		if t.state != stateDeprecated {
			count++
		}
	}
	metricTunnelsDeclared.Set(float64(count))
}
