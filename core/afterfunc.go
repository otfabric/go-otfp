// SPDX-License-Identifier: MIT

package core

import (
	"context"
	"sync/atomic"
	"time"
)

// AfterFunc arranges to call f on a goroutine of its own once ctx ends, as
// context.AfterFunc does, for a fingerprinter whose f calls a method of a
// connection the Dialer returned: for example SetDeadline, to end the I/O
// pending on it when the scan is cancelled. The built-in fingerprinters'
// sessions use it. Since v0.14.0.
//
// f is application code that nothing else waits for. With the options of
// an engine, a call of f counts in the engine's EngineStats.Abandoned, in
// the category of probes (EngineConfig.MaxAbandoned), from when it starts
// until it returns. When that category is full as AfterFunc is called, f
// is never called: the pending I/O then ends at its own deadline. The
// check is made then, and not when ctx ends, because the probe that ctx
// belongs to is abandoned and counted at that same moment. A panic in f is
// recovered; a runtime.Goexit ends its goroutine only.
//
// stop keeps f from being called when it has not started, and otherwise
// waits for it to return, at most bound: an f that outlasts the bound keeps
// running and stays counted until it returns. stop reports whether it kept
// f from being called. Calling stop more than once is safe.
func (o Options) AfterFunc(ctx context.Context, bound time.Duration, f func()) (stop func() bool) {
	b := o.budget
	if b != nil && !b.admit(catProbe) {
		return func() bool { return true }
	}
	done := make(chan struct{})
	cancel := context.AfterFunc(ctx, func() {
		defer close(done)
		if b != nil {
			b.add(catProbe, 1)
			defer b.add(catProbe, -1)
		}
		defer func() { _ = recover() }()
		f()
	})
	var kept atomic.Bool
	return func() bool {
		if kept.Load() {
			return true
		}
		if cancel() {
			kept.Store(true)
			return true
		}
		t := time.NewTimer(bound)
		defer t.Stop()
		select {
		case <-done:
		case <-t.C:
		}
		return false
	}
}
