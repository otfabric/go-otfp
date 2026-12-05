// SPDX-License-Identifier: MIT

package core

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

// DefaultMaxAbandoned is the number of abandoned calls an engine lets run
// before it refuses new probes, when EngineConfig.MaxAbandoned is not set.
const DefaultMaxAbandoned = 64

// RefusedByCapacity is a refusal of a probe because too many abandoned
// calls of the engine are still running (EngineConfig.MaxAbandoned).
const RefusedByCapacity = "capacity"

// ErrAbandoned is the cause of the error of a probe whose context ended
// while application code of the probe was running: an Observer, a Logger, a
// Dialer, OnProbe or the fingerprinter. The engine stopped waiting for it;
// the code may still be running, and a fingerprinter that ignores its
// context may still send. The error also wraps the context's error.
var ErrAbandoned = errors.New("the probe's context ended while application code of the probe ran, and the engine stopped waiting for it")

// ErrCapacity is the cause of a refusal by RefusedByCapacity: the engine's
// abandoned calls that have not returned reached EngineConfig.MaxAbandoned.
var ErrCapacity = errors.New("too many abandoned calls of application code are still running")

// EngineStats is a snapshot of an engine's accounting of the application
// code it stopped waiting for (EngineConfig.MaxAbandoned) and of the
// application panics it recovered.
type EngineStats struct {
	// Abandoned is the number of calls the engine stopped waiting for
	// that have not returned yet: probes, decisions (Authorize) and
	// OnProbe facts. Each counts until its code returns or ends its
	// goroutine.
	Abandoned int
	// RefusedAtCapacity counts the probes refused with ErrCapacity.
	RefusedAtCapacity uint64
	// DroppedFacts counts the ProbeFacts not given to OnProbe because the
	// engine was at capacity.
	DroppedFacts uint64
	// RecoveredPanics counts the panics in methods of a probe's error that
	// a scan recovered (see Engine.Scan).
	RecoveredPanics uint64
	// ExitedErrorMethods counts the methods of a probe's error that called
	// runtime.Goexit while a scan inspected them (see Engine.Scan): the
	// probe's result was kept and did not stop the scan. Since v0.13.0.
	ExitedErrorMethods uint64
}

// Stats returns the engine's accounting of abandoned calls. It is safe for
// concurrent use; a nil *Engine has none.
func (e *Engine) Stats() EngineStats {
	if e == nil || e.budget == nil {
		return EngineStats{}
	}
	b := e.budget
	b.mu.Lock()
	n := b.abandoned
	b.mu.Unlock()
	return EngineStats{Abandoned: n, RefusedAtCapacity: b.refused.Load(), DroppedFacts: b.dropped.Load(),
		RecoveredPanics: b.panics.Load(), ExitedErrorMethods: b.exited.Load()}
}

// budget counts the engine's abandoned calls. It belongs to the Engine and
// outlives every scan, so a scan never starts with a fresh count while
// calls of an earlier one still run.
type budget struct {
	mu        sync.Mutex // guards abandoned
	max       int
	abandoned int

	refused, dropped, panics, exited atomic.Uint64
}

func newBudget(max int) *budget {
	if max <= 0 {
		max = DefaultMaxAbandoned
	}
	return &budget{max: max}
}

// admit reports whether new application code may start: fewer abandoned
// calls than the maximum are running. Every engine that runs a probe has a
// budget (NewEngine); the zero Engine runs none.
func (b *budget) admit() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.abandoned < b.max
}

// recovered counts a recovered panic.
func (b *budget) recovered() { b.panics.Add(1) }

func (b *budget) add(n int) {
	b.mu.Lock()
	b.abandoned += n
	b.mu.Unlock()
}

// Job states.
const (
	jobRunning = iota
	jobDone
	jobAbandoned
)

// job is application code that the engine runs on a goroutine of its own
// and waits for until a context ends. Neither a panic (recovered by the
// code it runs) nor runtime.Goexit reaches the waiter. A job the waiter
// abandons counts in its budget until its goroutine ends.
type job struct {
	b     *budget
	mu    sync.Mutex // guards state; attempt uses it for its shared fields
	state int
	// done is closed when the job ends; nil when the waiter's context can
	// never end, and then wg is waited for instead, which allocates
	// nothing.
	done chan struct{}
	wg   sync.WaitGroup
}

// init prepares j for one run waited for under ctx.
func (j *job) init(b *budget, ctx context.Context) {
	j.b = b
	if ctx.Done() != nil {
		j.done = make(chan struct{})
	} else {
		j.wg.Add(1)
	}
}

func newJob(b *budget, ctx context.Context) *job {
	j := &job{}
	j.init(b, ctx)
	return j
}

// start runs fn on the job's goroutine.
func (j *job) start(fn func()) {
	go func() {
		defer j.exit()
		fn()
	}()
}

// exit ends the job; the job's goroutine defers it.
func (j *job) exit() {
	j.mu.Lock()
	if j.state == jobAbandoned {
		j.b.add(-1)
	} else {
		j.state = jobDone
	}
	j.mu.Unlock()
	if j.done != nil {
		close(j.done)
	} else {
		j.wg.Done()
	}
}

// wait waits for the job until ctx ends. It reports true when it abandoned
// the job, which then counts in the budget until it ends, and false when
// the job ended first.
func (j *job) wait(ctx context.Context) bool {
	if j.done == nil {
		j.wg.Wait()
		return false
	}
	select {
	case <-j.done:
		return false
	case <-ctx.Done():
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.state == jobDone {
		return false
	}
	j.state = jobAbandoned
	j.b.add(1)
	return true
}

// abandoned reports whether the waiter has abandoned the job. Call with
// j.mu held.
func (j *job) abandoned() bool { return j.state == jobAbandoned }
