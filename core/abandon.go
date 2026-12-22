// SPDX-License-Identifier: MIT

package core

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

// DefaultMaxAbandoned is the number of abandoned calls of each category an
// engine lets run before it refuses new probes (probes, decisions and the
// audit gate) or drops observations, when EngineConfig.MaxAbandoned is not
// set.
const DefaultMaxAbandoned = 64

// DefaultProbeTimeoutFactor is the bound of one probe when
// EngineConfig.ProbeTimeout is not set, in multiples of the target's
// per-operation timeout (Target.EffectiveTimeout). Since v0.14.0.
const DefaultProbeTimeoutFactor = 10

// RefusedByCapacity is a refusal of a probe because too many abandoned
// probes and decisions of the engine are still running
// (EngineConfig.MaxAbandoned).
const RefusedByCapacity = "capacity"

// ErrAbandoned is the cause of the error of a probe whose context ended, or
// whose bound (EngineConfig.ProbeTimeout) passed, while application code of
// the probe was running: Authorize, Observer.OnStart, a Dialer, the
// fingerprinter or a method of its error. The engine stopped waiting for it; the code may still be
// running, and a fingerprinter that ignores its context may still send. The
// error also wraps the context's error (context.DeadlineExceeded at the
// bound).
var ErrAbandoned = errors.New("the probe's context ended while application code of the probe ran, and the engine stopped waiting for it")

// ErrCapacity is the cause of a refusal by RefusedByCapacity: the engine's
// abandoned probes and decisions that have not returned reached
// EngineConfig.MaxAbandoned.
var ErrCapacity = errors.New("too many abandoned calls of application code are still running")

// EngineStats is a snapshot of an engine's accounting of the application
// code it stopped waiting for (EngineConfig.MaxAbandoned) and of the
// application failures it contained.
type EngineStats struct {
	// Abandoned is the number of calls the engine stopped waiting for that
	// have not returned yet, of every category: probes, decisions
	// (Authorize) and the audit gate (Observer.OnStart), counted against
	// MaxAbandoned for new probes, and the observations of
	// AbandonedObservations. Each counts until its code returns or ends its
	// goroutine. It also counts the calls of a connection's method that the
	// session of a built-in fingerprinter makes when the probe's context
	// ends (Options.AfterFunc) while they run.
	Abandoned int
	// AbandonedObservations is the part of Abandoned that observes and
	// decides nothing: deliveries of OnProbe, Observer.OnResult and the
	// Logger that outlasted their bound. The deliveries of OnProbe have a
	// budget of their own (MaxAbandoned, since v0.19.0), and those of
	// Observer.OnResult and the Logger another: while one is full, its
	// observations are dropped and counted (DroppedFacts,
	// DroppedObservations), and no probe is refused. Since v0.14.0.
	AbandonedObservations int
	// AbandonedFacts is the part of AbandonedObservations that are
	// deliveries of OnProbe. Since v0.19.0.
	AbandonedFacts int
	// AbandonedTotal counts every call that ever counted in Abandoned,
	// every category, the session hook's calls included: it only grows,
	// so a call abandoned and returned between two calls of Stats is still
	// seen. Since v0.17.0.
	AbandonedTotal uint64
	// AbandonedObservationsTotal is the part of AbandonedTotal that
	// counted in AbandonedObservations. Since v0.17.0.
	AbandonedObservationsTotal uint64
	// RefusedAtCapacity counts the probes refused with ErrCapacity.
	RefusedAtCapacity uint64
	// DroppedFacts counts the ProbeFacts not given to OnProbe because the
	// facts were at capacity: their budget (MaxAbandoned) full, or
	// ObservationQueue facts waiting (three quarters of it for the facts
	// that decide nothing, see EngineConfig.OnProbe).
	DroppedFacts uint64
	// DroppedSecurityFacts is the part of DroppedFacts that belongs to the
	// audit trail (see EngineConfig.OnProbe): only an OnProbe that does not
	// keep up loses one, never the Logger, Observer.OnResult or the other
	// facts. Since v0.19.0.
	DroppedSecurityFacts uint64
	// DroppedObservations counts the log lines and Observer.OnResult calls
	// dropped because their own lane or budget was full, or past the lane's bound of log text
	// (since v0.16.0) or of exchanges (see ObservationQueue, since
	// v0.18.0). Since v0.15.0.
	DroppedObservations uint64
	// RecoveredPanics counts the panics in methods of a probe's error that
	// a scan recovered (see Engine.Scan).
	RecoveredPanics uint64
	// ExitedErrorMethods counts the methods of a probe's error that called
	// runtime.Goexit while a scan inspected them (see Engine.Scan): the
	// probe's result was kept and did not stop the scan. Since v0.13.0.
	ExitedErrorMethods uint64
	// FailedObservations counts the calls of an observer that panicked or
	// called runtime.Goexit: OnProbe, Observer.OnResult, and the Logger,
	// whether the engine or a fingerprinter logged. The probe's result, the
	// scan's early stop and what is sent are as without the observer.
	// Since v0.14.0; OnProbe since v0.15.0.
	FailedObservations uint64
	// FailedGates counts the probes not sent because the audit gate,
	// Observer.OnStart, did not allow them: it panicked, called
	// runtime.Goexit, or had not returned when the probe's context ended
	// or its bound passed. Since v0.15.0.
	FailedGates uint64
}

// Stats returns the engine's accounting of abandoned calls. It is safe for
// concurrent use; a nil *Engine has none.
func (e *Engine) Stats() EngineStats {
	if e == nil || e.budget == nil {
		return EngineStats{}
	}
	b := e.budget
	b.mu.Lock()
	n, f := b.count[catProbe], b.count[catFact]
	o := b.count[catObservation] + f
	tn, to := b.total[catProbe], b.total[catObservation]+b.total[catFact]
	b.mu.Unlock()
	return EngineStats{Abandoned: n + o, AbandonedObservations: o, AbandonedFacts: f,
		AbandonedTotal: tn + to, AbandonedObservationsTotal: to, RefusedAtCapacity: b.refused.Load(),
		DroppedFacts: b.dropped.Load(), DroppedSecurityFacts: b.droppedAudit.Load(), DroppedObservations: b.droppedObs.Load(), RecoveredPanics: b.panics.Load(),
		ExitedErrorMethods: b.exited.Load(), FailedObservations: b.failed.Load(), FailedGates: b.gates.Load()}
}

// category is what an abandoned call counts as. Observations have budgets
// of their own, so that an observer that blocks never refuses a probe, and
// the probe facts one apart, so that a Logger or an OnResult that blocks
// never drops a fact.
type category uint8

const (
	catProbe       category = iota // probes, decisions and the audit gate
	catObservation                 // Observer.OnResult, the Logger
	catFact                        // OnProbe
	categories

	// catNone is a step of library code that waits for a job of its own
	// which counts itself (decide waiting for Authorize): abandoned there,
	// the waiting job counts nothing, so that one call of the application
	// counts once.
	catNone = categories
)

// budget counts the engine's abandoned calls, by category. It belongs to
// the Engine and outlives every scan, so a scan never starts with a fresh
// count while calls of an earlier one still run.
type budget struct {
	mu    sync.Mutex // guards count and total
	max   int
	count [categories]int
	total [categories]uint64 // every unit ever taken: count only grows here

	refused, dropped, droppedAudit, droppedObs, panics, exited, failed, gates atomic.Uint64
}

func newBudget(max int) *budget {
	if max <= 0 {
		max = DefaultMaxAbandoned
	}
	return &budget{max: max}
}

// admit reports whether new application code of category c may start:
// fewer abandoned calls of c than the maximum are running. Every engine
// that runs a probe has a budget (NewEngine); the zero Engine runs none.
func (b *budget) admit(c category) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.count[c] < b.max
}

// recovered counts a recovered panic.
func (b *budget) recovered() { b.panics.Add(1) }

// add changes the count of category c by n; a unit taken (n > 0) also
// counts in the category's total. catNone counts nothing.
func (b *budget) add(c category, n int) {
	if c == catNone {
		return
	}
	b.mu.Lock()
	b.count[c] += n
	if n > 0 {
		b.total[c] += uint64(n)
	}
	b.mu.Unlock()
}

// Job states.
const (
	jobRunning = iota
	jobDone
	jobAbandoned
)

// job is application code that the engine runs on a goroutine of its own
// and waits for until a context ends. Every context a job is waited for
// under ends: the engine derives it with the probe's bound
// (EngineConfig.ProbeTimeout) or an observation's. Neither a panic
// (recovered by the code it runs) nor runtime.Goexit reaches the waiter. A
// job the waiter abandons counts in its budget, in the category of the step
// it was in, until its goroutine ends.
type job struct {
	b     *budget
	mu    sync.Mutex // guards state and cat; attempt uses it for its shared fields
	state int
	cat   category // what an abandon counts as: the current step's
	took  category // what the abandon counted as
	done  chan struct{}
}

// init prepares j for one run of category c.
func (j *job) init(b *budget, c category) {
	j.b, j.cat = b, c
	j.done = make(chan struct{})
}

func newJob(b *budget, c category) *job {
	j := &job{}
	j.init(b, c)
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
		j.b.add(j.took, -1)
	} else {
		j.state = jobDone
	}
	j.mu.Unlock()
	close(j.done)
}

// wait waits for the job until ctx ends; ctx always ends (see job). It
// reports true when it abandoned the job, which then counts in the budget
// until it ends (unless it was in a step of catNone, see enter), and false
// when the job ended first.
func (j *job) wait(ctx context.Context) bool {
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
	j.state, j.took = jobAbandoned, j.cat
	j.b.add(j.took, 1)
	return true
}

// abandoned reports whether the waiter has abandoned the job. Call with
// j.mu held.
func (j *job) abandoned() bool { return j.state == jobAbandoned }

// enter makes c the category of the job's current step. A job abandoned in
// a step of catNone counted nothing; when it goes on into a step of a
// category, it counts there from then on, until it ends. Call with j.mu
// held.
func (j *job) enter(c category) {
	j.cat = c
	if j.state == jobAbandoned && j.took == catNone && c != catNone {
		j.took = c
		j.b.add(c, 1)
	}
}
