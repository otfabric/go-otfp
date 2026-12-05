// SPDX-License-Identifier: MIT

package core

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"sort"
	"sync"
	"time"
)

// Observer receives scan progress callbacks, e.g. for audit logs or
// progress bars. Implementations must be safe for concurrent use when
// EngineConfig.Parallel is set, and should not block: a callback runs on the
// goroutine of its probe, with no lock of the engine held, and delays that
// probe only. It may call the engine (Scan, Detect, Plan, Stats) and cancel
// the scan's context; the engine has no Close. When the scan's context
// ends while a callback runs, the scan stops waiting for the probe: its
// result is then an error wrapping ErrAbandoned and the context's error
// (or the result OnResult was given, when the callback was OnResult), the
// callback keeps running and counts against EngineConfig.MaxAbandoned, and
// the probe calls nothing more, the fingerprinter included.
//
// A callback that does not return normally is recovered by the engine, in
// sequential and in parallel scans, and becomes the error of that probe's
// result (a *DetectError of operation "observer"); the scan goes on. That
// holds for a panic and for runtime.Goexit, which ends the goroutine the
// engine runs the probe on and no other (the error then wraps
// ErrCallbackExited, and OnResult is not called for that probe). When
// OnStart does not return normally the fingerprinter is not run: an
// observer that records every probe before it is sent sees no probe it did
// not record. A probe that a decision refuses (Authorize, or Engine.Detect
// above MaxIntrusiveness) gets no OnStart; its result goes to OnResult.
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
	// Options.Trace.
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

	// Observer receives progress callbacks. Nil disables them.
	Observer Observer

	// Logger receives debug output. Nil is silent.
	Logger Logger

	// Authorize, when set, decides every probe of Scan and Detect before
	// the fingerprinter is called, so before anything of the probe is
	// dialled or sent: see Authorizer. Nil allows every probe the
	// selection above runs.
	Authorize Authorizer

	// OnProbe, when set, receives the facts of every probe: skipped,
	// refused, started, finished and withdrawn (ProbeFact), keyed by the
	// scan and the attempt. It is called on a goroutine of its own for each
	// fact, and the engine waits for it until the scan's context ends: it
	// should return at once. A call the engine stopped waiting for keeps
	// running and counts against MaxAbandoned; later facts of the scan may
	// then overlap it. Facts that follow the end of the scan's context (the
	// cancelled probes, the finished fact of an abandoned probe) are not
	// waited for and may arrive after Scan returns. A fact the engine cannot
	// deliver at capacity is dropped and counted (EngineStats.DroppedFacts).
	// A panic or runtime.Goexit in it is ignored; it cannot change what the
	// engine does. Nil reports nothing and costs nothing.
	OnProbe func(ProbeFact)

	// MaxAbandoned bounds the application code the engine stopped waiting
	// for and that has not returned: probes whose context ended while an
	// Observer, Logger, Dialer, OnProbe or fingerprinter ran, decisions of
	// Authorize, and OnProbe calls. Each such call keeps one unit of the
	// engine's budget until its code returns or ends its goroutine, across
	// scans: Go cannot stop it. While the budget is full, a new probe is
	// refused at once without calling any application code (a
	// *RefusedError by RefusedByCapacity, ErrCapacity) and facts are
	// dropped. Calls that were running when the budget filled can still be
	// abandoned, so the count can exceed the bound by as many. Zero or
	// negative means DefaultMaxAbandoned. Engine.Stats reports the count.
	MaxAbandoned int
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
	return &Engine{registry: registry, config: config, budget: newBudget(config.MaxAbandoned)}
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
// probe's goroutine, as the last step of the probe, which the scan waits
// for only until ctx ends, like the fingerprinter: a method that blocks is
// abandoned and counted (EngineStats.Abandoned), and the probe's result is
// the one it settled. A method that panics or calls runtime.Goexit leaves
// the probe's result as it is, and the scan goes on as if that probe did
// not stop it; a panic is counted (EngineStats.RecoveredPanics) and
// reported to the Logger with its stack, a Goexit is counted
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
		e.skip(ctx, scan, target, sk.info, sk.reason)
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
	fp := e.registry.Get(p, target.Network)
	if fp == nil {
		return Result{}, &ProtocolNotFoundError{Protocol: p}
	}
	r, _ := e.run(ctx, fp, target, e.newScan(), false)
	return r, nil
}

func (e *Engine) options() Options {
	return Options{Mode: e.config.Mode, Trace: e.config.Trace, Logger: e.config.Logger,
		MaxIntrusiveness: e.config.MaxIntrusiveness, Dialer: e.config.Dialer}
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
func (e *Engine) skip(ctx context.Context, scan string, target Target, info Info, reason SkipReason) {
	if e.config.OnProbe == nil {
		return
	}
	e.fact(ctx, ProbeFact{Stage: ProbeSkipped, Scan: scan, Target: target, Protocol: info.Protocol, Skip: reason})
}

// plan returns the fingerprinters a scan of target considers, in order,
// and, when facts is set, those of the target's network it leaves out.
func (e *Engine) plan(target Target, facts bool) ([]Fingerprinter, []skipped) {
	include := map[Protocol]bool{}
	for _, p := range e.config.Protocols {
		include[p] = true
	}
	exclude := map[Protocol]bool{}
	for _, p := range e.config.Exclude {
		exclude[p] = true
	}
	var (
		out, likely []Fingerprinter
		left        []skipped
	)
	for _, fp := range e.registry.Plan(target) {
		info := fp.Info()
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
		out = append(out, fp)
		if hasPort(info.Ports, target.Port) {
			likely = append(likely, fp)
		}
	}
	if e.config.LikelyOnly && len(likely) > 0 {
		if facts {
			for _, fp := range out {
				if info := fp.Info(); !hasPort(info.Ports, target.Port) {
					left = append(left, skipped{info, SkipNotLikely})
				}
			}
		}
		return likely, left
	}
	return out, left
}

// run executes one fingerprinter and normalises its result, on a goroutine
// of the engine's own: a fingerprinter or a callback that calls
// runtime.Goexit ends that goroutine and not the caller's, and the probe's
// result records it. The caller's Observer and Logger are called through
// callback: see Observer. run waits for the probe until ctx ends; then it
// abandons the probe, which counts in the engine's budget until it returns
// and reports nothing more (see abandon). With decide, the probe also
// decides whether its result ends the scan (stopAfter), as its last step;
// a probe that did not get to decide, or that was abandoned, does not stop
// the scan.
func (e *Engine) run(ctx context.Context, fp Fingerprinter, target Target, scan string, decide bool) (Result, stopDecision) {
	info := fp.Info()
	a := &attempt{e: e, protocol: info.Protocol, decide: decide}
	if scan != "" {
		a.id = newDetectionID()
	}
	if err := ctx.Err(); err != nil {
		return a.notStarted(ctx, target, scan, err), stopDecision{}
	}
	if !e.budget.admit() {
		e.budget.refused.Add(1)
		return a.atCapacity(ctx, target, scan), stopDecision{}
	}
	a.job.init(e.budget, ctx)
	// The first step, set before the goroutine starts: an abandon is
	// always attributed to a step.
	a.op, a.name = "detect", "the fingerprinter, or a Dialer or Logger it called,"
	go a.run(ctx, fp, info, target, scan)
	if !a.job.wait(ctx) && !a.stopped {
		// The probe's goroutine has ended: its fields are the scan's.
		return a.r, a.decision
	}
	return a.abandon(ctx, target, scan), stopDecision{}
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
		a.e.fact(ctx, f)
	}
	return r
}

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
	reported  bool // the ProbeFinished fact was handed to OnProbe

	r     Result
	fact  ProbeFact // the facts' key and stage so far
	meter *meter    // with OnProbe
	start time.Time
	done  bool
	// stopped: the probe's goroutine stopped at a step it stopped waiting
	// for when the context ended; its result is then the abandon result
	// even when the goroutine ends before the scan stops waiting for it.
	stopped bool
	// decision: whether the result ends the scan (decideStop).
	decision stopDecision
}

// step records the step the probe's goroutine is in.
func (a *attempt) step(op, name string) {
	a.job.mu.Lock()
	a.op, a.name = op, name
	a.job.mu.Unlock()
}

// gone reports whether the scan abandoned the probe: it then reports
// nothing more and starts no further step.
func (a *attempt) gone() bool {
	a.job.mu.Lock()
	defer a.job.mu.Unlock()
	return a.job.abandoned()
}

// abandon is the result of a probe whose context ended while it ran. When
// its result was already being reported, that result stands; otherwise the
// result is an error wrapping ErrAbandoned and the context's error. The
// ProbeFinished fact is reported here, not by the probe's goroutine.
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
		r = ErrorResult(a.protocol, &DetectError{Protocol: a.protocol, Op: op,
			Err: abandonedError{name: name, err: ctx.Err()}})
	}
	if !isSettled && a.id != "" {
		r.DetectionID = a.id
	}
	if a.e.config.OnProbe != nil && !refused {
		a.e.fact(ctx, ProbeFact{Stage: stage, Scan: scan, DetectionID: r.DetectionID, Target: target,
			Protocol: a.protocol, Err: r.Error, Matched: r.Matched, Confidence: r.Confidence, Duration: r.Duration})
	}
	return r
}

// atCapacity is the result of a probe the engine refuses because its
// budget of abandoned calls is full: no application code is called for
// it, OnResult and the Logger included; OnProbe gets its ProbeRefused fact
// only if the budget has room again.
func (a *attempt) atCapacity(ctx context.Context, target Target, scan string) Result {
	err := &RefusedError{Protocol: a.protocol, Addr: target.Addr(), By: RefusedByCapacity, Err: ErrCapacity}
	r := ErrorResult(a.protocol, err)
	if a.id != "" {
		r.DetectionID = a.id
	}
	if a.e.config.OnProbe != nil {
		a.e.fact(ctx, ProbeFact{Stage: ProbeRefused, Scan: scan, DetectionID: r.DetectionID, Target: target, Protocol: a.protocol, Err: err})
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

func (a *attempt) run(ctx context.Context, fp Fingerprinter, info Info, target Target, scan string) {
	defer a.job.exit()
	defer func() {
		if a.done || a.gone() {
			return
		}
		a.job.mu.Lock()
		op, name := a.op, a.name
		a.job.mu.Unlock()
		if op == opDecide {
			// runtime.Goexit in a method of the probe's error, once its
			// result was settled and reported: that result stands and does
			// not stop the scan; the exit is counted.
			a.e.budget.exited.Add(1)
			return
		}
		// runtime.Goexit in the fingerprinter or in a callback: the
		// probe's result says so, and its connections were closed by the
		// deferred calls that ran on the way out.
		r := a.r
		x := ErrorResult(r.Protocol, &DetectError{Protocol: r.Protocol, Op: op, Err: callbackError{name: name, v: ErrCallbackExited}})
		if r.DetectionID != "" {
			x.DetectionID = r.DetectionID
		}
		if !r.Timestamp.IsZero() {
			x.Timestamp = r.Timestamp
		}
		x.Duration, x.Exchanges = r.Duration, r.Exchanges
		if x.Duration == 0 && !a.start.IsZero() {
			x.Duration = time.Since(a.start)
		}
		a.r = x
		a.finished(ctx)
	}()
	a.probe(ctx, fp, info, target, scan)
	a.done = true
}

// probe runs the steps of one probe, keeping a.r current so that a Goexit
// in any of them finds what is known. Once the scan has abandoned the
// probe, it starts no further step: in particular the fingerprinter is not
// called after OnStart or a decision that returned late.
func (a *attempt) probe(ctx context.Context, fp Fingerprinter, info Info, target Target, scan string) {
	e := a.e
	a.r = Result{Protocol: info.Protocol}
	id := a.id
	if id != "" {
		a.r.DetectionID = id
		a.fact = ProbeFact{Scan: scan, DetectionID: id, Target: target, Protocol: info.Protocol}
	}
	opts := e.options()
	if e.config.OnProbe != nil {
		a.meter = &meter{}
		opts.meter = a.meter
	}
	if info.Intrusiveness > e.config.MaxIntrusiveness {
		a.refuse(ctx, target, &RefusedError{Protocol: info.Protocol, Addr: target.Addr(), By: RefusedByIntrusiveness, Err: errIntrusiveness})
		return
	}
	if e.config.Authorize != nil {
		a.step("authorize", "Authorize")
		if err := e.decide(ctx, e.probe(info, target, scan, id)); err != nil {
			a.refuse(ctx, target, err)
			return
		}
	}
	var r Result
	a.step("observer", "Observer.OnStart")
	err := e.observe(info.Protocol, "OnStart", func(o Observer) { o.OnStart(info.Protocol, target) })
	a.start = time.Now()
	if a.gone() {
		return
	}
	if err == nil {
		if e.config.OnProbe != nil {
			f := a.fact
			f.Stage = ProbeStarted
			a.step("onprobe", "OnProbe")
			if e.fact(ctx, f) || a.gone() {
				// The context ended while OnProbe ran: as abandoned.
				a.stopped = true
				return
			}
		}
		a.step("detect", "the fingerprinter, or a Dialer or Logger it called,")
		r, err = e.safeDetect(ctx, fp, target, opts)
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
	if !a.settle(target, info.Protocol) {
		return
	}
	a.finished(ctx)
	a.decideStop(ctx, target)
}

// opDecide is the step in which a probe decides whether its result ends
// the scan.
const opDecide = "decide"

// decideStop decides, for a scan, whether the probe's settled result ends
// it (stopAfter), as the probe's last step. stopAfter inspects the
// result's error, whose methods may be the application's: they run here,
// inside the probe's job, so the scan waits for them only until its
// context ends and counts them when it abandons them. A panic in one is
// recovered (stopAfterGuarded); a runtime.Goexit is counted by run. Either
// way the probe does not stop the scan.
func (a *attempt) decideStop(ctx context.Context, target Target) {
	if !a.decide {
		return
	}
	a.step(opDecide, "a method of the probe's error")
	stop, refine, why := a.e.stopAfterGuarded(ctx, a.r, target)
	a.job.mu.Lock()
	a.decision = stopDecision{stop: stop, refine: refine, why: why}
	a.job.mu.Unlock()
}

// refuse settles a probe a decision refused: nothing was sent.
func (a *attempt) refuse(ctx context.Context, target Target, err error) {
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
	if gone {
		return
	}
	if a.e.config.OnProbe != nil {
		f := a.fact
		f.Err = err
		a.step("onprobe", "OnProbe")
		a.e.fact(ctx, f)
	}
	a.settle(target, r.Protocol)
}

// settle logs the result and hands it to OnResult. It reports false, and
// does neither, when the scan has abandoned the probe; from its start on,
// a scan that abandons the probe reports the result settle was given.
func (a *attempt) settle(target Target, p Protocol) bool {
	e := a.e
	a.job.mu.Lock()
	if a.job.abandoned() {
		a.job.mu.Unlock()
		return false
	}
	a.settled, a.isSettled = a.r, true
	a.job.mu.Unlock()
	if e.config.Logger != nil {
		a.step("logger", "Logger.Debugf")
		r := a.r
		if err := callback(p, "logger", "Logger.Debugf", func() {
			e.config.Logger.Debugf("otfp: %s %s: %s", target, p.Slug(), r)
		}); err != nil {
			a.r = failed(a.r, err)
		}
	}
	a.step("observer", "Observer.OnResult")
	r := a.r
	if err := e.observe(p, "OnResult", func(o Observer) { o.OnResult(r) }); err != nil {
		a.r = failed(a.r, err)
	}
	return true
}

// finished reports the settled result of a probe no decision refused,
// unless the scan has abandoned the probe: abandon reports it then.
func (a *attempt) finished(ctx context.Context) {
	if a.e.config.OnProbe == nil || a.fact.Stage == ProbeRefused {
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
	f.Stage, f.Err = ProbeFinished, a.r.Error
	f.Matched, f.Confidence, f.Duration = a.r.Matched, a.r.Confidence, a.r.Duration
	if a.meter != nil {
		f.Counts = a.meter.counts()
	}
	a.step("onprobe", "OnProbe")
	a.e.fact(ctx, f)
}

// observe calls the Observer, when there is one, through callback.
func (e *Engine) observe(p Protocol, method string, call func(Observer)) error {
	if e.config.Observer == nil {
		return nil
	}
	return callback(p, "observer", "Observer."+method, func() { call(e.config.Observer) })
}

// callback runs one call into the caller's code. A call that does not
// return normally is recovered and reported as a *DetectError of the given
// operation, so that it ends one probe and not the scan or, on a goroutine
// of a parallel scan, the process.
func callback(p Protocol, op, name string, call func()) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = &DetectError{Protocol: p, Op: op, Err: callbackError{name: name, v: v}}
		}
	}()
	call()
	return nil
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

// failed returns the error result that replaces r when a callback about r
// did not return normally: the attempt's identifier, times and trace stay.
func failed(r Result, err error) Result {
	x := ErrorResult(r.Protocol, err)
	x.DetectionID, x.Timestamp, x.Duration, x.Exchanges = r.DetectionID, r.Timestamp, r.Duration, r.Exchanges
	return x
}

// safeDetect turns a panicking fingerprinter into an error result so that
// one broken third-party fingerprinter cannot take a scan down.
func (e *Engine) safeDetect(ctx context.Context, fp Fingerprinter, target Target, opts Options) (r Result, err error) {
	defer func() {
		if v := recover(); v != nil {
			r, err = Result{}, &DetectError{Protocol: fp.Info().Protocol, Op: "detect", Err: panicError{v}}
		}
	}()
	return fp.Detect(ctx, target, opts)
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
// and reported to the Logger with its stack, instead of ending the process.
func (e *Engine) stopAfterGuarded(ctx context.Context, r Result, target Target) (stop bool, refine Protocol, why SkipReason) {
	defer func() {
		if v := recover(); v != nil {
			stop, refine, why = false, ProtocolUnknown, 0
			e.reportPanic(ctx, r.Protocol, v, debug.Stack())
		}
	}()
	return e.stopAfter(r, target)
}

// reportPanic counts a panic the engine recovered from a method of a
// probe's error and gives it, with stack, to the Logger's Errorf on a
// goroutine of its own, waited for until ctx ends like other application
// code; at capacity it is only counted.
func (e *Engine) reportPanic(ctx context.Context, p Protocol, v any, stack []byte) {
	e.budget.recovered()
	l := e.config.Logger
	if l == nil || !e.budget.admit() {
		return
	}
	j := newJob(e.budget, ctx)
	j.start(func() {
		defer func() { _ = recover() }()
		l.Errorf("otfp: %s: a method of the probe's error panicked, the probe's result is kept: %s\n%s", p.Slug(), toString(v), stack)
	})
	j.wait(ctx)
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

func (e *Engine) runSequential(ctx context.Context, target Target, plan []Fingerprinter, scan string) []Result {
	var results []Result
	stopped, refine, why := false, ProtocolUnknown, SkipReason(0)
	n := 0
	for i, fp := range plan {
		info := fp.Info()
		if stopped && (refine == ProtocolUnknown || info.Refines != refine) {
			e.skip(ctx, scan, target, info, why)
			continue
		}
		if !e.wait(ctx, n) {
			e.cancelled(ctx, scan, target, plan[i:])
			break
		}
		n++
		// Once stopped, the refinements that still run decide nothing.
		r, d := e.run(ctx, fp, target, scan, !stopped)
		results = append(results, r)
		if !stopped {
			stopped, refine, why = d.stop, d.refine, d.why
		}
	}
	return results
}

// cancelled reports the probes a scan did not start because its context
// ended. The context has ended, so the scan does not wait for OnProbe: the
// facts are delivered in order on one goroutine, possibly after Scan
// returned.
func (e *Engine) cancelled(ctx context.Context, scan string, target Target, rest []Fingerprinter) {
	if e.config.OnProbe == nil {
		return
	}
	fs := make([]ProbeFact, 0, len(rest))
	for _, fp := range rest {
		fs = append(fs, ProbeFact{Stage: ProbeSkipped, Scan: scan, Target: target, Protocol: fp.Info().Protocol, Skip: SkipCancelled})
	}
	e.facts(ctx, fs)
}

func (e *Engine) runParallel(ctx context.Context, target Target, plan []Fingerprinter, scan string) []Result {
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
	for i, fp := range plan {
		infos[i] = fp.Info()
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
	for i, fp := range plan {
		if !e.wait(ctx, i) {
			e.cancelled(ctx, scan, target, plan[i:])
			break
		}
		if sem != nil {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
			}
			if ctx.Err() != nil {
				e.cancelled(ctx, scan, target, plan[i:])
				break
			}
		}
		mu.Lock()
		if skip(i) {
			reason := why
			mu.Unlock()
			e.skip(ctx, scan, target, infos[i], reason)
			if sem != nil {
				<-sem
			}
			continue
		}
		fctx, cancel := context.WithCancel(ctx)
		running[i] = cancel
		mu.Unlock()

		wg.Add(1)
		go func(i int, fp Fingerprinter) {
			defer wg.Done()
			defer cancel()
			if sem != nil {
				defer func() { <-sem }()
			}
			// The probe decides whether it ends the scan on its own
			// goroutine, inside its job: the result's error methods may be
			// the application's, and they run before the lock and within
			// the probe's context.
			r, d := e.run(fctx, fp, target, scan, true)
			stop, ref, reason := d.stop, d.refine, d.why

			mu.Lock()
			delete(running, i)
			if killedBy[i] {
				// Cancelled by our own early stop: not a result, whatever
				// the fingerprinter made of the cancellation.
				mu.Unlock()
				if e.config.OnProbe != nil {
					e.fact(ctx, ProbeFact{Stage: ProbeWithdrawn, Scan: scan, DetectionID: r.DetectionID,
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
		}(i, fp)
	}
	// Bounded by ctx: each probe's goroutine calls application code only
	// inside jobs it waits for until ctx (or the probe's context, derived
	// from it) ends: the fingerprinter and its callbacks, the methods of
	// its error (decideStop) and OnProbe. What it abandons is counted.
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
	for _, fp := range reg.All() {
		if i := fp.Info(); i.Protocol == a && i.Refines == b {
			return true
		}
	}
	return false
}
