// SPDX-License-Identifier: MIT

package core

import (
	"fmt"
	"slices"
	"sync"
)

// Registry holds fingerprinters, at most one per protocol and network. It is
// safe for concurrent use. The zero value is an empty registry, ready to
// use; a nil *Registry holds nothing and refuses Register.
//
// Register calls a fingerprinter's Info once, with no lock held, and keeps
// what it returns: Get, All, Plan, Protocols and the engine go by that
// Info and never call Info again. No Info runs under the registry's lock,
// so Info may call the registry; an Info that would block, panic or end
// its goroutine later has no effect, since it is not called (since
// v0.14.0).
type Registry struct {
	mu      sync.RWMutex
	entries []entry
}

// entry is a registered fingerprinter and the Info it reported when it was
// registered.
type entry struct {
	fp   Fingerprinter
	info Info
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{} }

// Register adds fp. It fails when fp is nil, when a fingerprinter for the
// same protocol and network is already registered, or when Info reports an
// invalid protocol.
func (r *Registry) Register(fp Fingerprinter) error {
	if r == nil {
		return fmt.Errorf("register: nil registry")
	}
	if fp == nil {
		return fmt.Errorf("register: nil fingerprinter")
	}
	info := fp.Info()
	if !info.Protocol.IsValid() {
		return fmt.Errorf("register: invalid protocol %d", info.Protocol)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, have := range r.entries {
		if have.info.Protocol == info.Protocol && have.info.Network == info.Network {
			return fmt.Errorf("register: %s over %s already registered", info.Protocol, info.Network)
		}
	}
	// Kept in the order All returns: by Priority then protocol, and in
	// registration order among equals.
	i := len(r.entries)
	for i > 0 && before(info, r.entries[i-1].info) {
		i--
	}
	r.entries = slices.Insert(r.entries, i, entry{fp: fp, info: info})
	return nil
}

// MustRegister is Register that panics on error, for package-level setup.
func (r *Registry) MustRegister(fps ...Fingerprinter) *Registry {
	for _, fp := range fps {
		if err := r.Register(fp); err != nil {
			panic(err)
		}
	}
	return r
}

// Get returns the fingerprinter for protocol p over network n, or nil.
func (r *Registry) Get(p Protocol, n Network) Fingerprinter {
	en, _ := r.get(p, n)
	return en.fp
}

// All returns every fingerprinter, ordered by Priority then protocol. The
// slice is the caller's.
func (r *Registry) All() []Fingerprinter {
	all := r.all()
	if all == nil {
		return nil
	}
	out := make([]Fingerprinter, len(all))
	for i, e := range all {
		out[i] = e.fp
	}
	return out
}

// Protocols returns the distinct protocols registered, in numeric order.
func (r *Registry) Protocols() []Protocol {
	seen := map[Protocol]bool{}
	for _, en := range r.all() {
		seen[en.info.Protocol] = true
	}
	out := make([]Protocol, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// Plan returns the fingerprinters that apply to target, in the order the
// engine runs them: those of target.Network only; first those whose
// well-known ports include target.Port, then the rest, each group by
// Priority. It goes by the Info each fingerprinter reported at Register.
func (r *Registry) Plan(target Target) []Fingerprinter {
	plan := r.plan(target)
	out := make([]Fingerprinter, len(plan))
	for i, en := range plan {
		out[i] = en.fp
	}
	return out
}

// plan is Plan with each fingerprinter's Info from Register: the engine
// calls no Info after Register (see Registry).
func (r *Registry) plan(target Target) []entry {
	var likely, rest []entry
	for _, en := range r.all() {
		if en.info.Network != target.Network {
			continue
		}
		if hasPort(en.info.Ports, target.Port) {
			likely = append(likely, en)
		} else {
			rest = append(rest, en)
		}
	}
	return append(likely, rest...)
}

// all returns a copy of the entries, in the order of All.
func (r *Registry) all() []entry {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.entries)
}

// get returns the entry for protocol p over network n.
func (r *Registry) get(p Protocol, n Network) (entry, bool) {
	if r == nil {
		return entry{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, e := range r.entries {
		if e.info.Protocol == p && e.info.Network == n {
			return e, true
		}
	}
	return entry{}, false
}

// before reports whether a fingerprinter with info a runs before one with b:
// by Priority, then protocol.
func before(a, b Info) bool {
	if a.Priority != b.Priority {
		return a.Priority < b.Priority
	}
	return a.Protocol < b.Protocol
}

func hasPort(ports []int, p int) bool {
	return slices.Contains(ports, p)
}
