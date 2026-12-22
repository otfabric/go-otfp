// SPDX-License-Identifier: MIT

package core

import (
	"context"
	"errors"
	"fmt"
	"math"
	"runtime/debug"
	"slices"
	"sort"
	"sync"
	"time"
)

// Observer is the application's audit gate before each probe, and its
// observer of each probe's result. Implementations must be safe for
// concurrent use when EngineConfig.Parallel is set. Which hook to use: an
// audit trail that must record every probe before anything of it is sent
// uses OnStart; a decision whether a probe may be sent uses
// EngineConfig.Authorize; progress bars, debug output and metrics use
// EngineConfig.OnProbe (ProbeStarted, ProbeFinished) or OnResult, which
// only observe.
//
// OnStart is the audit gate, since v0.15.0 nothing else: it is called on
// the probe's goroutine before the fingerprinter, with no lock of the
// engine held, and the probe waits for it, because it decides. It fails
// closed: when it panics, calls runtime.Goexit, or has not returned when
// the probe's context ends or its bound (EngineConfig.ProbeTimeout)
// passes, the fingerprinter is not called and nothing of the probe is
// sent, so an audit trail that records every probe before it is sent
// never misses one. The probe's result is then an error: a *DetectError
// of operation "observer" (which wraps ErrCallbackExited for a Goexit), or
// one wrapping ErrAbandoned; such probes are counted
// (EngineStats.FailedGates), and an OnStart still running counts against
// MaxAbandoned like a probe. An OnStart used for progress output is a gate
// all the same: use OnProbe for that.
//
// OnResult only observes: it is called on the engine's observation lane
// with the result the scan reports, after the result is settled and the
// scan has decided whether it ends it, so it changes neither, nor the
// probes the scan sends. No probe or scan waits for it. A call the lane
// cannot hold is dropped and counted (EngineStats.DroppedObservations);
// one that panics or calls runtime.Goexit is counted
// (EngineStats.FailedObservations); one that has not returned after the
// target's per-operation timeout is abandoned and counted
// (EngineStats.AbandonedObservations). It may arrive after Scan returned
// (Engine.Flush waits for it). A probe that a decision refuses (Authorize,
// or Engine.Detect above MaxIntrusiveness) gets no OnStart; its result
// goes to OnResult. A probe whose fingerprinter or OnStart ended its
// goroutine gets no OnResult.
type Observer interface {
	// OnStart is called before a fingerprinter runs.
	OnStart(p Protocol, target Target)
	// OnResult is called after it ran, with the result the scan reports
	// for it.
	OnResult(r Result)
}

// EngineConfig configures an Engine. The zero value runs every applicable
// fingerprinter sequentially in detect mode, without early stop.
type EngineConfig struct {
	// Mode is passed to each fingerprinter: ModeDetect or ModeIdentify.
	Mode Mode

	// Trace records raw exchanges in each Result, within the bounds of
	// Options.Trace. Observer.OnResult gets a traced result while the
	// observation lane holds less than 32 MiB of exchanges for it; past
	// that, the call is dropped and counted (EngineStats.DroppedObservations,
	// since v0.18.0). The results Scan and Detect return keep their traces.
	Trace bool

	// Protocols, when non-empty, restricts the scan to these protocols.
	// NewEngine copies the slice, and Exclude: the caller keeps its own.
	Protocols []Protocol

	// Exclude removes protocols from the scan.
	Exclude []Protocol

	// MaxIntrusiveness skips fingerprinters that send more than this.
	// The zero value, Passive, skips the ReadOnly ones (SunSpec); set
	// ReadOnly to run all.
	MaxIntrusiveness Intrusiveness

	// LikelyOnly runs only the fingerprinters whose well-known ports
	// include the target port, falling back to all when none does.
	LikelyOnly bool

	// EarlyStop stops after the first result with Confidence at least
	// HighConfidenceThreshold. Fingerprinters that refine the matched
	// protocol (SunSpec refines Modbus) still run.
	EarlyStop bool

	// HighConfidenceThreshold is the early-stop threshold. Zero means
	// ConfidenceHigh.
	HighConfidenceThreshold Confidence

	// StopOnRefused stops a scan when a TCP connection is refused:
	// nothing listens on the port, so no other TCP fingerprinter can
	// succeed either. It has no effect on UDP targets.
	StopOnRefused bool

	// Parallel runs fingerprinters concurrently. Many field devices accept
	// a single TCP connection only; leave it off for OT networks.
	Parallel bool

	// MaxConcurrency bounds Parallel. Zero or negative is unbounded.
	MaxConcurrency int

	// MinInterval is the minimum delay between starting two
	// fingerprinters, to stay below IDS rate thresholds.
	MinInterval time.Duration

	// Dialer opens every connection of the scan, TCP and UDP, for example
	// to apply an address allowlist against the resolved IP, to dial
	// through a proxy or to bind a source address. Nil uses net.Dialer
	// with the target's timeout. With Parallel it is called concurrently.
	Dialer Dialer

	// Observer is the audit gate before each probe (OnStart) and an
	// observer of each result (OnResult); see Observer for which hook to
	// use. Nil disables both.
	Observer Observer

	// Logger receives debug output. Nil is silent. It only observes, on
	// the engine's observation lane (see Logger).
	Logger Logger

	// Authorize, when set, decides every probe of Scan and Detect before
	// the fingerprinter is called, so before anything of the probe is
	// dialled or sent: see Authorizer. Nil allows every probe the
	// selection above runs.
	Authorize Authorizer

	// OnProbe, when set, receives the facts of every probe: skipped,
	// refused, started, finished and withdrawn (ProbeFact), keyed by the
	// scan and the attempt. It is the hook for progress and debug output.
	// Facts are delivered in the order they happen on a lane of their own
	// (since v0.19.0), a goroutine of the engine's, one at a time, and no
	// probe, scan or dispatcher waits for them: they may arrive after Scan
	// returned (Engine.Flush waits for them), and at the same time as a
	// call of the Logger or Observer.OnResult. It changes nothing the
	// engine does. The lane holds ObservationQueue facts; past that, or
	// while the facts' budget (MaxAbandoned) is full, a fact is dropped and
	// counted (EngineStats.DroppedFacts), and no probe is refused. No other
	// observation takes this room, and the facts that decide nothing take
	// at most three quarters of it: ProbeWithdrawn, and ProbeSkipped for
	// any reason but SkipIntrusiveness. The others are the audit trail,
	// what the scan was allowed to send, refused and sent; one of them that
	// is lost also counts in EngineStats.DroppedSecurityFacts. A call that
	// has not returned after the target's per-operation timeout
	// (Target.EffectiveTimeout) is abandoned: it keeps running and counts
	// in EngineStats.AbandonedFacts, and later facts are delivered on a new
	// goroutine and may overlap it. A panic or runtime.Goexit in it is
	// counted (EngineStats.FailedObservations). Nil reports nothing and
	// costs nothing. Since v0.15.0 (before, the probe waited for each
	// fact).
	OnProbe func(ProbeFact)

	// MaxAbandoned bounds the application code the engine stopped waiting
	// for and that has not returned, in three categories, each with this
	// bound. Probes: probes abandoned while the fingerprinter, a Dialer,
	// Authorize, the audit gate (Observer.OnStart) or a method of the
	// probe's error ran, decisions of Authorize, and the calls of a
	// connection's method a built-in fingerprinter's session makes when
	// the probe's context ends (Options.AfterFunc). Observations:
	// deliveries of Observer.OnResult and the Logger on the observation
	// lane that outlasted their bound. Facts: deliveries of OnProbe on its
	// lane that did (since v0.19.0). Each such call keeps
	// one unit of its category until its code returns or ends its
	// goroutine, across scans: Go cannot stop it. While the probes'
	// category is full, a new probe is refused at once without calling
	// any application code (a *RefusedError by RefusedByCapacity,
	// ErrCapacity); while the observations' or the facts' category is full,
	// those are dropped and counted, and nothing is refused. The probes' count
	// is checked when a probe starts, and calls that were running when it
	// filled can still be abandoned, so it can exceed the bound by as
	// many; the counts of observations and facts cannot exceed it. Zero or negative
	// means DefaultMaxAbandoned. Engine.Stats reports the counts.
	MaxAbandoned int

	// ProbeTimeout bounds how long the engine waits for one probe, all its
	// steps included: Authorize, the audit gate (Observer.OnStart), the
	// fingerprinter and the Dialer it calls, and the methods of its error.
	// No probe waits for an observation. At the bound,
	// as when the scan's context ends, the probe's context ends and the
	// engine stops waiting for it: the probe is abandoned and counted (see
	// MaxAbandoned), and its result wraps ErrAbandoned and
	// context.DeadlineExceeded unless it was already settled. The bound
	// holds whatever the scan's context, context.Background() included.
	// Zero or negative means DefaultProbeTimeoutFactor times the target's
	// per-operation timeout (Target.EffectiveTimeout); no value disables
	// it. Since v0.14.0.
	ProbeTimeout time.Duration
}

// DefaultEngineConfig returns the configuration the otfp package and the
// otprobe CLI use: sequential, early stop at ConfidenceHigh, stop when the
// port refuses connections, read-only probes allowed, detect mode.
func DefaultEngineConfig() EngineConfig {
	return EngineConfig{
		EarlyStop:               true,
		HighConfidenceThreshold: ConfidenceHigh,
		StopOnRefused:           true,
		MaxIntrusiveness:        ReadOnly,
	}
}

// SafeEngineConfig returns a conservative configuration for production OT
// networks: DefaultEngineConfig limited to passive probes, the likely
// protocols of the port first and only, and 250 ms between probes.
func SafeEngineConfig() EngineConfig {
	c := DefaultEngineConfig()
	c.MaxIntrusiveness = Passive
	c.LikelyOnly = true
	c.MinInterval = 250 * time.Millisecond
	return c
}

// Engine runs the fingerprinters of a registry against targets. It is safe
// for concurrent use and keeps no state between scans: there is nothing to
// close. The zero Engine, a nil *Engine and an engine over a nil registry
// have no fingerprinters: Scan returns ErrNoFingerprinters and Detect a
// *ProtocolNotFoundError.
type Engine struct {
	registry *Registry
	config   EngineConfig
	budget   *budget // the abandoned calls of every scan (MaxAbandoned)
	lane     *lane   // the log lines and results of every scan
	facts    *lane   // the probe facts of every scan (OnProbe)
}

// NewEngine returns an engine over registry. The engine keeps its own copy
// of config, the Protocols and Exclude slices included; the registry, the
// Dialer, the Observer, the Logger, Authorize and OnProbe are shared with
// the caller.
func NewEngine(registry *Registry, config EngineConfig) *Engine {
	if config.HighConfidenceThreshold <= 0 {
		config.HighConfidenceThreshold = ConfidenceHigh
	}
	config.Protocols = slices.Clone(config.Protocols)
	config.Exclude = slices.Clone(config.Exclude)
	b := newBudget(config.MaxAbandoned)
	return &Engine{registry: registry, config: config, budget: b, lane: newLane(b, ObservationQueue), facts: newFactLane(b)}
}

// Config returns a copy of the engine's configuration: changing it,
// its Protocols and Exclude slices included, does not change the engine.
func (e *Engine) Config() EngineConfig {
	if e == nil {
		return EngineConfig{}
	}
	c := e.config
	c.Protocols = slices.Clone(c.Protocols)
	c.Exclude = slices.Clone(c.Exclude)
	return c
}

// Report is the outcome of a scan of one target.
type Report struct {
	Target     Target        `json:"target"`
	StartedAt  time.Time     `json:"startedAt"`
	FinishedAt time.Time     `json:"finishedAt"`
	Duration   time.Duration `json:"duration"`
	// Results holds every result, matched ones first, by confidence.
	Results []Result `json:"results"`
	// Best is the most specific, most confident match, or a
	// ProtocolUnknown result when nothing matched.
	Best Result `json:"best"`
}

// Matches returns the matched results, best first.
func (r Report) Matches() []Result {
	var out []Result
	for _, x := range r.Results {
		if x.Matched {
			out = append(out, x)
		}
	}
	return out
}

// Scan validates target and runs the applicable fingerprinters against it.
// It returns an error only when the target is invalid or no fingerprinter
// applies; per-protocol failures are in the results.
//
// Scan inspects each probe's error (StopOnRefused), and the methods of an
// error a fingerprinter returns are the application's. They run on the
// probe's goroutine, as the last step of the probe that runs application
// code, which the scan waits for only until ctx ends or the probe's bound
// passes, like the fingerprinter: a method that blocks is
// abandoned and counted (EngineStats.Abandoned), and the probe's result is
// the one it settled. A method that panics or calls runtime.Goexit leaves
// the probe's result as it is, and the scan goes on as if that probe did
// not stop it; a panic is counted (EngineStats.RecoveredPanics) and
// queued for the Logger with its stack, a Goexit is counted
// (EngineStats.ExitedErrorMethods). This holds for sequential and parallel
// scans.
func (e *Engine) Scan(ctx context.Context, target Target) (Report, error) {
	if err := target.Validate(); err != nil {
		return Report{}, err
	}
	if e == nil {
		return Report{}, ErrNoFingerprinters
	}
	plan, skipped := e.plan(target, e.config.OnProbe != nil)
	if len(plan) == 0 {
		return Report{}, ErrNoFingerprinters
	}
	scan := e.newScan()
	for _, sk := range skipped {
		e.skip(scan, target, sk.info, sk.reason)
	}
	rep := Report{Target: target, StartedAt: time.Now()}
	if e.config.Parallel {
		rep.Results = e.runParallel(ctx, target, plan, scan)
	} else {
		rep.Results = e.runSequential(ctx, target, plan, scan)
	}
	rep.FinishedAt = time.Now()
	rep.Duration = rep.FinishedAt.Sub(rep.StartedAt)
	sortResults(rep.Results)
	rep.Best = best(rep.Results, e.registry)
	return rep, nil
}

// Detect runs one protocol's fingerprinter against target, over
// target.Network. It names its protocol, so Protocols, Exclude and
// LikelyOnly do not apply; MaxIntrusiveness and Authorize do. A
// fingerprinter graded above MaxIntrusiveness is not called: its result's
// Error is a *RefusedError (RefusedByIntrusiveness), with a nil error from
// Detect.
func (e *Engine) Detect(ctx context.Context, target Target, p Protocol) (Result, error) {
	if err := target.Validate(); err != nil {
		return Result{}, err
	}
	if e == nil {
		return Result{}, &ProtocolNotFoundError{Protocol: p}
	}
	en, ok := e.registry.get(p, target.Network)
	if !ok {
		return Result{}, &ProtocolNotFoundError{Protocol: p}
	}
	r, _ := e.run(ctx, en, target, e.newScan(), false)
	return r, nil
}

func (e *Engine) options(target Target) Options {
	o := Options{Mode: e.config.Mode, Trace: e.config.Trace,
		MaxIntrusiveness: e.config.MaxIntrusiveness, Dialer: e.config.Dialer, budget: e.budget}
	switch l := e.config.Logger.(type) {
	case nil:
	case nopLogger: // the library's own: nothing to format or queue
		o.Logger = l
	default:
		o.Logger = observedLogger{l: l, lane: e.lane, bound: e.observationBound(target)}
	}
	return o
}

// newScan returns the identifier of a new Scan or Detect call when a
// decision point or an observation wants one, and "" otherwise.
func (e *Engine) newScan() string {
	if e.config.Authorize == nil && e.config.OnProbe == nil {
		return ""
	}
	return newDetectionID()
}

// skipped is a fingerprinter the selection left out, for a fact.
type skipped struct {
	info   Info
	reason SkipReason
}

// skip reports a skipped probe.
func (e *Engine) skip(scan string, target Target, info Info, reason SkipReason) {
	if e.config.OnProbe == nil {
		return
	}
	e.fact(ProbeFact{Stage: ProbeSkipped, Scan: scan, Target: target, Protocol: info.Protocol, Skip: reason})
}

// plan returns the fingerprinters a scan of target considers, in order,
// and, when facts is set, those of the target's network it leaves out.
func (e *Engine) plan(target Target, facts bool) ([]entry, []skipped) {
	include := map[Protocol]bool{}
	for _, p := range e.config.Protocols {
		include[p] = true
	}
	exclude := map[Protocol]bool{}
	for _, p := range e.config.Exclude {
		exclude[p] = true
	}
	var (
		out, likely []entry
		left        []skipped
	)
	for _, en := range e.registry.plan(target) {
		info := en.info
		switch {
		case (len(include) > 0 && !include[info.Protocol]) || exclude[info.Protocol]:
			if facts {
				left = append(left, skipped{info, SkipNotSelected})
			}
			continue
		case info.Intrusiveness > e.config.MaxIntrusiveness:
			if facts {
				left = append(left, skipped{info, SkipIntrusiveness})
			}
			continue
		}
		out = append(out, en)
		if hasPort(info.Ports, target.Port) {
			likely = append(likely, en)
		}
	}
	if e.config.LikelyOnly && len(likely) > 0 {
		if facts {
			for _, en := range out {
				if !hasPort(en.info.Ports, target.Port) {
					left = append(left, skipped{en.info, SkipNotLikely})
				}
			}
		}
		return likely, left
	}
	return out, left
}

// probeBound is the longest the engine waits for one probe against target,
// all its steps included: EngineConfig.ProbeTimeout, or
// DefaultProbeTimeoutFactor times the target's per-operation timeout.
func (e *Engine) probeBound(t Target) time.Duration {
	if e.config.ProbeTimeout > 0 {
		return e.config.ProbeTimeout
	}
	d := t.EffectiveTimeout()
	if d > math.MaxInt64/DefaultProbeTimeoutFactor {
		return math.MaxInt64 // saturated: the product would wrap negative
	}
	return DefaultProbeTimeoutFactor * d
}

// observationBound is the longest the observation lane waits for one
// delivery about target: the target's per-operation timeout, and no longer
// than a probe.
func (e *Engine) observationBound(t Target) time.Duration {
	return min(t.EffectiveTimeout(), e.probeBound(t))
}

// run executes one fingerprinter and normalises its result, on a goroutine
// of the engine's own: a fingerprinter or a callback that calls
// runtime.Goexit ends that goroutine and not the caller's. run waits for
// the probe until ctx ends or the probe's bound (probeBound) passes; then it
// abandons the probe, which counts in the engine's budget until it returns
// and reports nothing more (see abandon). With decide, the probe also
// decides whether its result ends the scan (stopAfter), once its result is
// settled. The probe then queues its observations (the Logger's line,
// OnResult, the ProbeFinished fact) on the engine's lane and ends: it
// waits for no observer. A probe that did not get to decide does not stop
// the scan. run calls no application code on the caller's goroutine: the
// fingerprinter's Info is the one the registry kept at Register.
func (e *Engine) run(ctx context.Context, en entry, target Target, scan string, decide bool) (Result, stopDecision) {
	a := &attempt{e: e, protocol: en.info.Protocol, decide: decide}
	if scan != "" {
		a.id = newDetectionID()
	}
	if err := ctx.Err(); err != nil {
		return a.notStarted(ctx, target, scan, err), stopDecision{}
	}
	if !e.budget.admit(catProbe) {
		e.budget.refused.Add(1)
		return a.atCapacity(ctx, target, scan), stopDecision{}
	}
	// The probe's context ends with the scan's or at the probe's bound,
	// whichever comes first: no wait for application code is longer.
	pctx, cancel := context.WithTimeout(ctx, e.probeBound(target))
	defer cancel()
	a.job.init(e.budget, catProbe)
	// The first step, set before the goroutine starts: an abandon is
	// always attributed to a step.
	a.op, a.name = "detect", "the fingerprinter, or a Dialer it called,"
	go a.run(pctx, en, target, scan)
	if !a.job.wait(pctx) {
		// The probe's goroutine has ended: its fields are the scan's.
		return a.r, a.decision
	}
	r := a.abandon(pctx, target, scan)
	a.job.mu.Lock()
	d := a.decision
	a.job.mu.Unlock()
	return r, d
}

// stopDecision is whether a probe's result ends the scan, and if so which
// protocol may still be refined and why the others are skipped (stopAfter).
type stopDecision struct {
	stop   bool
	refine Protocol
	why    SkipReason
}

// notStarted is the result of a probe whose context ended before it
// started: no application code is called for it. With Authorize it is
// refused as a decision that came too late (ErrLateDecision), and it is
// reported as a ProbeRefused fact; otherwise its error is the context's
// and its fact ProbeSkipped (SkipCancelled).
func (a *attempt) notStarted(ctx context.Context, target Target, scan string, cause error) Result {
	var (
		r Result
		f = ProbeFact{Scan: scan, DetectionID: a.id, Target: target, Protocol: a.protocol}
	)
	if a.e.config.Authorize != nil {
		err := &RefusedError{Protocol: a.protocol, Addr: target.Addr(), By: RefusedByAuthorize,
			Err: fmt.Errorf("%w: %w", ErrLateDecision, cause)}
		r = ErrorResult(a.protocol, err)
		f.Stage, f.Err = ProbeRefused, err
	} else {
		r = ErrorResult(a.protocol, &DetectError{Protocol: a.protocol, Op: "detect", Err: cause})
		f.Stage, f.DetectionID, f.Skip = ProbeSkipped, "", SkipCancelled
	}
	if a.id != "" {
		r.DetectionID = a.id
	}
	if a.e.config.OnProbe != nil {
		a.e.fact(f)
	}
	return r
}

// Phases of a probe on its goroutine, in order. A runtime.Goexit ends the
// phase it happens in, not the probe (see resume).
const (
	// phaseProbe: the decisions, the audit gate (Observer.OnStart) and the
	// fingerprinter, up to the settled result.
	phaseProbe = iota
	// phaseDecide: whether the settled result ends the scan (decideStop).
	phaseDecide
	// phaseReport: the observations of the result, queued (report).
	phaseReport
	phaseDone
)

// attempt is one probe on its goroutine. The fields under "shared" are
// guarded by job.mu: the goroutine of the scan reads them when it abandons
// the probe. The others belong to the probe's goroutine until it ends.
type attempt struct {
	e        *Engine
	job      job
	protocol Protocol
	id       string // the DetectionID when the scan has facts or decisions

	decide bool // decide whether the result ends the scan (decideStop)

	// shared
	op, name  string // the step running: what a Goexit or an abandon is attributed to
	settled   Result // the result being reported, once isSettled
	isSettled bool
	refused   bool // a decision refused the probe
	reported  bool // the ProbeFinished fact was queued for OnProbe
	// decision: whether the result ends the scan (decideStop), made before
	// the scan abandoned the probe.
	decision stopDecision

	phase int
	// exitedProbe: the fingerprinter or the audit gate ended the probe's
	// goroutine; only its ProbeFinished fact is reported.
	exitedProbe bool
	r           Result
	fact        ProbeFact // the facts' key and stage so far
	meter       *meter    // with OnProbe
	start       time.Time
}

// step records the step the probe's goroutine is in, and what the probe
// counts as when the scan abandons it in that step.
func (a *attempt) step(op, name string, c category) {
	a.job.mu.Lock()
	a.op, a.name = op, name
	a.job.enter(c)
	a.job.mu.Unlock()
}

// gone reports whether the scan abandoned the probe: it then reports
// nothing more and starts no further step.
func (a *attempt) gone() bool {
	a.job.mu.Lock()
	defer a.job.mu.Unlock()
	return a.job.abandoned()
}

// abandon is the result of a probe whose context ended, or whose bound
// passed, while it ran. When its result was already settled, that result
// stands; otherwise the result is an error wrapping ErrAbandoned and the
// context's error. The ProbeFinished fact is reported here, unless the
// probe's goroutine reported it.
func (a *attempt) abandon(ctx context.Context, target Target, scan string) Result {
	a.job.mu.Lock()
	op, name, settled, isSettled, refused := a.op, a.name, a.settled, a.isSettled, a.refused || a.reported
	a.job.mu.Unlock()
	var r Result
	stage := ProbeFinished
	switch {
	case isSettled:
		r = settled
	case op == "authorize":
		// The decision was pending: refused, as decide refuses it.
		err := &RefusedError{Protocol: a.protocol, Addr: target.Addr(), By: RefusedByAuthorize,
			Err: fmt.Errorf("%w: %w", ErrLateDecision, ctx.Err())}
		r, refused, stage = ErrorResult(a.protocol, err), false, ProbeRefused
	default:
		if op == opGate {
			a.e.budget.gates.Add(1)
		}
		r = ErrorResult(a.protocol, &DetectError{Protocol: a.protocol, Op: op,
			Err: abandonedError{name: name, err: ctx.Err()}})
	}
	if !isSettled && a.id != "" {
		r.DetectionID = a.id
	}
	if a.e.config.OnProbe != nil && !refused {
		a.e.fact(ProbeFact{Stage: stage, Scan: scan, DetectionID: r.DetectionID, Target: target,
			Protocol: a.protocol, Err: r.Error, Matched: r.Matched, Confidence: r.Confidence, Duration: r.Duration})
	}
	return r
}

// atCapacity is the result of a probe the engine refuses because its
// budget of abandoned probes and decisions is full: no application code is
// called for it, OnResult and the Logger included; OnProbe gets its
// ProbeRefused fact, unless the lane of facts drops it.
func (a *attempt) atCapacity(ctx context.Context, target Target, scan string) Result {
	err := &RefusedError{Protocol: a.protocol, Addr: target.Addr(), By: RefusedByCapacity, Err: ErrCapacity}
	r := ErrorResult(a.protocol, err)
	if a.id != "" {
		r.DetectionID = a.id
	}
	if a.e.config.OnProbe != nil {
		a.e.fact(ProbeFact{Stage: ProbeRefused, Scan: scan, DetectionID: r.DetectionID, Target: target, Protocol: a.protocol, Err: err})
	}
	return r
}

// abandonedError is the cause of an abandoned probe's DetectError.
type abandonedError struct {
	name string // the step that was running
	err  error  // the context's error
}

func (x abandonedError) Error() string {
	return x.name + " had not returned: " + ErrAbandoned.Error() + ": " + x.err.Error()
}

// Unwrap returns ErrAbandoned and the context's error.
func (x abandonedError) Unwrap() []error { return []error{ErrAbandoned, x.err} }

func (a *attempt) run(ctx context.Context, en entry, target Target, scan string) {
	defer a.job.exit()
	a.resume(ctx, en, target, scan)
}

// resume runs the probe's phases from a.phase on. A runtime.Goexit in
// application code ends the phase it is in: the deferred call records it
// (exited) and resumes at the next phase, on the way out of the goroutine,
// so that an error method that ends its goroutine changes neither the
// result nor the scan. It stops once the scan has abandoned the probe.
func (a *attempt) resume(ctx context.Context, en entry, target Target, scan string) {
	defer func() {
		if a.phase == phaseDone || a.gone() {
			return
		}
		a.exited()
		a.resume(ctx, en, target, scan)
	}()
	for a.phase != phaseDone {
		if a.phase != phaseProbe && a.gone() {
			a.phase = phaseDone
			return
		}
		switch a.phase {
		case phaseProbe:
			a.probe(ctx, en, target, scan)
		case phaseDecide:
			a.decideStop(ctx, target)
			a.phase = phaseReport
		default: // phaseReport
			a.report(target)
			a.phase = phaseDone
		}
	}
}

// exited records a runtime.Goexit in the current phase and moves to the
// next one. In the fingerprinter or the audit gate (OnStart) the probe's
// result says so (ErrCallbackExited), and its connections were closed by
// the deferred calls that ran on the way out; OnResult is not called for
// it. In a method of the probe's error the result stands and does not
// stop the scan. phaseReport calls no application code: it only queues.
func (a *attempt) exited() {
	if a.phase == phaseDecide {
		a.e.budget.exited.Add(1)
		a.phase = phaseReport
		return
	}
	// phaseProbe
	a.job.mu.Lock()
	op, name := a.op, a.name
	a.job.mu.Unlock()
	if op == opGate {
		a.e.budget.gates.Add(1)
	}
	// In this phase a.r holds only the protocol and the DetectionID: the
	// fingerprinter's result is stored only once it has returned.
	r := a.r
	x := ErrorResult(r.Protocol, &DetectError{Protocol: r.Protocol, Op: op, Err: callbackError{name: name, v: ErrCallbackExited}})
	if r.DetectionID != "" {
		x.DetectionID = r.DetectionID
	}
	if !a.start.IsZero() {
		x.Duration = time.Since(a.start)
	}
	a.r = x
	a.settle()
	a.phase = phaseReport
	a.exitedProbe = true // no Logger line or OnResult for it
}

// probe runs the first phase of one probe, keeping a.r current so that a
// Goexit in any of its steps finds what is known, and sets the next phase.
// Once the scan has abandoned the probe, it starts no further step: in
// particular the fingerprinter is not called after OnStart or a decision
// that returned late.
func (a *attempt) probe(ctx context.Context, en entry, target Target, scan string) {
	e, info := a.e, en.info
	a.r = Result{Protocol: info.Protocol}
	id := a.id
	if id != "" {
		a.r.DetectionID = id
		a.fact = ProbeFact{Scan: scan, DetectionID: id, Target: target, Protocol: info.Protocol}
	}
	opts := e.options(target)
	if e.config.OnProbe != nil {
		a.meter = &meter{}
		opts.meter = a.meter
	}
	if info.Intrusiveness > e.config.MaxIntrusiveness {
		a.refuse(target, &RefusedError{Protocol: info.Protocol, Addr: target.Addr(), By: RefusedByIntrusiveness, Err: errIntrusiveness})
		return
	}
	if e.config.Authorize != nil {
		// The probe's goroutine only waits here, in decide, for the job
		// that runs Authorize, which counts itself when abandoned.
		a.step("authorize", "Authorize", catNone)
		if err := e.decide(ctx, e.probe(info, target, scan, id)); err != nil {
			a.refuse(target, err)
			return
		}
	}
	var r Result
	// OnStart is the audit gate: when it does not return normally, or the
	// scan stops waiting for it, the fingerprinter is not called.
	a.step(opGate, "Observer.OnStart", catProbe)
	err := e.observe(info.Protocol, "OnStart", func(o Observer) { o.OnStart(info.Protocol, target) })
	a.start = time.Now()
	if a.gone() {
		a.phase = phaseDone
		return
	}
	if err != nil {
		e.budget.gates.Add(1)
	} else {
		if e.config.OnProbe != nil {
			f := a.fact
			f.Stage = ProbeStarted
			e.fact(f)
		}
		a.step("detect", "the fingerprinter, or a Dialer it called,", catProbe)
		r, err = e.safeDetect(ctx, en, target, opts)
	}
	if err != nil {
		x := ErrorResult(info.Protocol, err)
		x.Exchanges = r.Exchanges
		r = x
	}
	if r.Protocol == ProtocolUnknown {
		r.Protocol = info.Protocol
	}
	if id != "" {
		r.DetectionID = id
	} else if r.DetectionID == "" {
		r.DetectionID = newDetectionID()
	}
	if r.Timestamp.IsZero() {
		r.Timestamp = time.Now()
	}
	r.Duration = time.Since(a.start)
	a.r = r
	a.phase = phaseDone
	if a.settle() {
		a.phase = phaseDecide
	}
}

// settle makes a.r the result the scan reports for the probe, whatever
// happens next. It reports false when the scan has already abandoned the
// probe.
func (a *attempt) settle() bool {
	a.job.mu.Lock()
	defer a.job.mu.Unlock()
	if a.job.abandoned() {
		return false
	}
	a.settled, a.isSettled = a.r, true
	return true
}

// opDecide is the step in which a probe decides whether its result ends
// the scan; opGate the one in which the audit gate (Observer.OnStart)
// runs.
const (
	opDecide = "decide"
	opGate   = "observer"
)

// decideStop decides, for a scan, whether the probe's settled result ends
// it (stopAfter). stopAfter inspects the result's error, whose methods may
// be the application's: they run here, inside the probe's job, so the scan
// waits for them only until the probe's context ends and counts them when
// it abandons them. A panic in one is recovered (stopAfterGuarded); a
// runtime.Goexit is counted by exited. Either way the probe does not stop
// the scan.
func (a *attempt) decideStop(ctx context.Context, target Target) {
	if !a.decide {
		return
	}
	a.step(opDecide, "a method of the probe's error", catProbe)
	stop, refine, why := a.e.stopAfterGuarded(ctx, a.r, target)
	a.job.mu.Lock()
	if !a.job.abandoned() {
		a.decision = stopDecision{stop: stop, refine: refine, why: why}
	}
	a.job.mu.Unlock()
}

// refuse settles a probe a decision refused: nothing was sent. Its result
// then goes to the Logger and OnResult; it decides nothing.
func (a *attempt) refuse(target Target, err error) {
	r := ErrorResult(a.r.Protocol, err)
	if a.r.DetectionID != "" {
		r.DetectionID = a.r.DetectionID
	}
	a.r = r
	a.fact.Stage = ProbeRefused
	a.job.mu.Lock()
	a.refused = true
	a.settled, a.isSettled = r, true
	gone := a.job.abandoned()
	a.job.mu.Unlock()
	a.phase = phaseDone
	if gone {
		return
	}
	if a.e.config.OnProbe != nil {
		f := a.fact
		f.Err = err
		a.e.fact(f)
	}
	a.phase = phaseReport
}

// report queues the observations of the settled result on the engine's
// lanes: the Logger's line and OnResult, in order, and the ProbeFinished fact
// of a probe no decision refused, unless the scan has abandoned the probe
// (abandon reports it then). It calls no application code and waits for
// none: what an observer does changes nothing of the probe or the scan.
func (a *attempt) report(target Target) {
	e, r := a.e, a.r
	if !a.exitedProbe && (e.config.Logger != nil || e.config.Observer != nil) {
		e.observeResult(target, r)
	}
	if e.config.OnProbe == nil || a.fact.Stage == ProbeRefused {
		return
	}
	a.job.mu.Lock()
	gone := a.job.abandoned()
	a.reported = !gone
	a.job.mu.Unlock()
	if gone {
		return
	}
	f := a.fact
	f.Stage, f.Err = ProbeFinished, r.Error
	f.Matched, f.Confidence, f.Duration = r.Matched, r.Confidence, r.Duration
	if a.meter != nil {
		f.Counts = a.meter.counts()
	}
	e.fact(f)
}

// observeResult queues the Logger's line about r and Observer.OnResult,
// for those that are set. It is a function of its own so that a probe
// without them allocates nothing for them. The line keeps only what
// Result.String shows, so it holds none of r's exchanges, evidence or
// fingerprint; OnResult holds all of r, and its exchanges count against
// the lane's bound of exchanges (observationTrace).
func (e *Engine) observeResult(target Target, r Result) {
	bound := e.observationBound(target)
	if l := e.config.Logger; l != nil {
		line := r
		line.Evidence, line.Fingerprint, line.Exchanges = nil, nil, nil
		e.lane.add(delivery{call: func() { l.Debugf("otfp: %s %s: %s", target, line.Protocol.Slug(), line) }, bound: bound})
	}
	if o := e.config.Observer; o != nil {
		e.lane.add(delivery{call: func() { o.OnResult(r) }, bound: bound, trace: traceOctets(r.Exchanges)})
	}
}

// observe calls the Observer, when there is one, through callback.
func (e *Engine) observe(p Protocol, method string, call func(Observer)) error {
	if e.config.Observer == nil {
		return nil
	}
	return callback(p, "observer", "Observer."+method, func() { call(e.config.Observer) })
}

// callback runs one call into the caller's code. A call that panics is
// recovered and reported as a *DetectError of the given operation, so that
// it ends one probe and not the scan or, on a goroutine of a parallel scan,
// the process.
func callback(p Protocol, op, name string, call func()) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = &DetectError{Protocol: p, Op: op, Err: callbackError{name: name, v: v}}
		}
	}()
	call()
	return nil
}

// contained runs an observer's call and reports whether it returned
// normally; a panic in it is recovered.
func contained(call func()) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	call()
	return true
}

// callbackError is the cause of a callback's DetectError.
type callbackError struct {
	name string
	v    any
}

func (c callbackError) Error() string { return c.name + " did not return normally: " + toString(c.v) }

// Unwrap returns the value the callback panicked with when it is an error,
// and ErrCallbackExited for a callback that called runtime.Goexit.
func (c callbackError) Unwrap() error {
	err, _ := c.v.(error)
	return err
}

// safeDetect turns a panicking fingerprinter into an error result so that
// one broken third-party fingerprinter cannot take a scan down.
func (e *Engine) safeDetect(ctx context.Context, en entry, target Target, opts Options) (r Result, err error) {
	defer func() {
		if v := recover(); v != nil {
			r, err = Result{}, &DetectError{Protocol: en.info.Protocol, Op: "detect", Err: panicError{v}}
		}
	}()
	return en.fp.Detect(ctx, target, opts)
}

type panicError struct{ v any }

func (p panicError) Error() string { return "fingerprinter panicked: " + toString(p.v) }

func toString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case error:
		return x.Error()
	}
	return "non-error value"
}

// stopAfter reports whether r ends the scan, and if so which protocol may
// still be refined and why the others are skipped.
func (e *Engine) stopAfter(r Result, target Target) (stop bool, refine Protocol, why SkipReason) {
	if e.config.EarlyStop && r.Matched && r.Confidence >= e.config.HighConfidenceThreshold {
		return true, r.Protocol, SkipEarlyStop
	}
	var ce *ConnectionError
	if e.config.StopOnRefused && target.Network == TCP && errors.As(r.Error, &ce) && ce.Refused() {
		return true, ProtocolUnknown, SkipPortRefused
	}
	return false, ProtocolUnknown, 0
}

// stopAfterGuarded is stopAfter on a probe's goroutine, which is the
// engine's (decideStop). stopAfter inspects the result's error, whose
// methods may be the application's: a panic in one counts as no stop,
// leaves the result as it is, and is counted (EngineStats.RecoveredPanics)
// and queued for the Logger with its stack, instead of ending the process.
// The panic value is rendered on the observation lane, inside its
// containment, so that a value whose Error panics in turn ends nothing
// either (since v0.17.0; v0.15.0 and v0.16.0 rendered it here and ended
// the process).
func (e *Engine) stopAfterGuarded(ctx context.Context, r Result, target Target) (stop bool, refine Protocol, why SkipReason) {
	defer func() {
		if v := recover(); v != nil {
			stop, refine, why = false, ProtocolUnknown, 0
			e.reportPanic(target, r.Protocol, v, debug.Stack())
		}
	}()
	return e.stopAfter(r, target)
}

// reportPanic counts a panic the engine recovered from a method of a
// probe's error and queues it, with stack, for the Logger's Errorf on the
// engine's observation lane.
func (e *Engine) reportPanic(target Target, p Protocol, v any, stack []byte) {
	e.budget.recovered()
	l := e.config.Logger
	if l == nil {
		return
	}
	// The panic value is rendered on the lane, inside its containment: its
	// Error method is the application's and may panic in turn, which on
	// the probe's goroutine, in the middle of a recovery, would end the
	// process.
	e.lane.add(delivery{call: func() {
		l.Errorf("otfp: %s: a method of the probe's error panicked, the probe's result is kept: %s\n%s", p.Slug(), toString(v), stack)
	}, bound: e.observationBound(target), size: len(stack)})
}

func (e *Engine) wait(ctx context.Context, i int) bool {
	if e.config.MinInterval <= 0 || i == 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(e.config.MinInterval)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (e *Engine) runSequential(ctx context.Context, target Target, plan []entry, scan string) []Result {
	var results []Result
	stopped, refine, why := false, ProtocolUnknown, SkipReason(0)
	n := 0
	for i, en := range plan {
		info := en.info
		if stopped && (refine == ProtocolUnknown || info.Refines != refine) {
			e.skip(scan, target, info, why)
			continue
		}
		if !e.wait(ctx, n) {
			e.cancelled(scan, target, plan[i:])
			break
		}
		n++
		// Once stopped, the refinements that still run decide nothing.
		r, d := e.run(ctx, en, target, scan, !stopped)
		results = append(results, r)
		if !stopped {
			stopped, refine, why = d.stop, d.refine, d.why
		}
	}
	return results
}

// cancelled reports the probes a scan did not start because its context
// ended.
func (e *Engine) cancelled(scan string, target Target, rest []entry) {
	if e.config.OnProbe == nil {
		return
	}
	for _, en := range rest {
		e.fact(ProbeFact{Stage: ProbeSkipped, Scan: scan, Target: target, Protocol: en.info.Protocol, Skip: SkipCancelled})
	}
}

func (e *Engine) runParallel(ctx context.Context, target Target, plan []entry, scan string) []Result {
	var (
		mu       sync.Mutex
		results  []Result
		wg       sync.WaitGroup
		stopped  bool
		why      SkipReason
		refine   = ProtocolUnknown
		running  = map[int]context.CancelFunc{} // by plan index
		infos    = make([]Info, len(plan))
		killedBy = map[int]bool{} // fingerprinters the early stop cancelled
	)
	for i, en := range plan {
		infos[i] = en.info
	}
	// skip reports whether, after a stop, fingerprinter i must not run:
	// only refinements of the matched protocol continue. Call with mu held.
	skip := func(i int) bool {
		return stopped && (refine == ProtocolUnknown || infos[i].Refines != refine)
	}
	var sem chan struct{}
	if e.config.MaxConcurrency > 0 {
		sem = make(chan struct{}, e.config.MaxConcurrency)
	}
	for i, en := range plan {
		if !e.wait(ctx, i) {
			e.cancelled(scan, target, plan[i:])
			break
		}
		if sem != nil {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
			}
			if ctx.Err() != nil {
				e.cancelled(scan, target, plan[i:])
				break
			}
		}
		mu.Lock()
		if skip(i) {
			reason := why
			mu.Unlock()
			e.skip(scan, target, infos[i], reason)
			if sem != nil {
				<-sem
			}
			continue
		}
		fctx, cancel := context.WithCancel(ctx)
		running[i] = cancel
		mu.Unlock()

		wg.Add(1)
		go func(i int, en entry) {
			defer wg.Done()
			defer cancel()
			if sem != nil {
				defer func() { <-sem }()
			}
			// The probe decides whether it ends the scan on its own
			// goroutine, inside its job: the result's error methods may be
			// the application's, and they run before the lock and within
			// the probe's context.
			r, d := e.run(fctx, en, target, scan, true)
			stop, ref, reason := d.stop, d.refine, d.why

			mu.Lock()
			delete(running, i)
			if killedBy[i] {
				// Cancelled by our own early stop: not a result, whatever
				// the fingerprinter made of the cancellation.
				mu.Unlock()
				if e.config.OnProbe != nil {
					e.fact(ProbeFact{Stage: ProbeWithdrawn, Scan: scan, DetectionID: r.DetectionID,
						Target: target, Protocol: infos[i].Protocol})
				}
				return
			}
			defer mu.Unlock()
			results = append(results, r)
			if stopped {
				return
			}
			if stop {
				stopped, refine, why = true, ref, reason
				// Cancel what is still running, except refinements of
				// the protocol that just matched.
				for j, c := range running {
					if skip(j) {
						killedBy[j] = true
						c()
					}
				}
			}
		}(i, en)
	}
	// Bounded: each probe's goroutine calls no application code itself
	// (the Info of each fingerprinter is the registry's, from Register). It
	// runs the probe in a job it waits for until the probe's context ends,
	// which the probe's bound (ProbeTimeout) ends whatever ctx: the
	// decisions, the audit gate, the fingerprinter and its callbacks, and
	// the methods of its error (decideStop). Observations are queued, never
	// waited for. What it abandons is counted.
	wg.Wait()
	return results
}

func sortResults(rs []Result) {
	sort.SliceStable(rs, func(i, j int) bool {
		if rs[i].Matched != rs[j].Matched {
			return rs[i].Matched
		}
		return rs[i].Confidence > rs[j].Confidence
	})
}

// best picks the matched result with the highest confidence; among equal
// confidences, a refining protocol (SunSpec) beats the one it refines
// (Modbus).
func best(rs []Result, reg *Registry) Result {
	var b *Result
	for i := range rs {
		r := &rs[i]
		if !r.Matched {
			continue
		}
		switch {
		case b == nil, r.Confidence > b.Confidence:
			b = r
		case r.Confidence == b.Confidence && refines(reg, r.Protocol, b.Protocol):
			b = r
		}
	}
	if b == nil {
		x := NoMatch(ProtocolUnknown)
		x.Details = "no OT protocol detected"
		return x
	}
	return *b
}

func refines(reg *Registry, a, b Protocol) bool {
	for _, en := range reg.all() {
		if en.info.Protocol == a && en.info.Refines == b {
			return true
		}
	}
	return false
}
