// SPDX-License-Identifier: MIT

package core

import (
	"context"
	"errors"
	"slices"
	"sort"
	"sync"
	"time"
)

// Observer receives scan progress callbacks, e.g. for audit logs or
// progress bars. Implementations must be safe for concurrent use when
// EngineConfig.Parallel is set, and must not block: a callback runs on the
// goroutine of its probe, with no lock of the engine held, and delays that
// probe only. It may cancel the scan's context.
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
	// scan and the attempt. It is called synchronously, on a goroutine of
	// its own for each fact, and the engine waits for it: it must not
	// block. A panic or runtime.Goexit in it is ignored; it cannot change
	// what the engine does. Nil reports nothing and costs nothing.
	OnProbe func(ProbeFact)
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
	return &Engine{registry: registry, config: config}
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
	fp := e.registry.Get(p, target.Network)
	if fp == nil {
		return Result{}, &ProtocolNotFoundError{Protocol: p}
	}
	return e.run(ctx, fp, target, e.newScan()), nil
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
func (e *Engine) skip(scan string, target Target, info Info, reason SkipReason) {
	if e.config.OnProbe == nil {
		return
	}
	e.fact(ProbeFact{Stage: ProbeSkipped, Scan: scan, Target: target, Protocol: info.Protocol, Skip: reason})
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
// callback: see Observer.
func (e *Engine) run(ctx context.Context, fp Fingerprinter, target Target, scan string) Result {
	a := &attempt{e: e}
	a.wg.Add(1)
	go a.run(ctx, fp, target, scan)
	a.wg.Wait()
	return a.r
}

// attempt is one probe on its goroutine.
type attempt struct {
	e     *Engine
	wg    sync.WaitGroup
	r     Result
	fact  ProbeFact // the facts' key and stage so far
	meter *meter    // with OnProbe
	start time.Time
	op    string // the step running: what a Goexit is attributed to
	name  string
	done  bool
}

func (a *attempt) run(ctx context.Context, fp Fingerprinter, target Target, scan string) {
	defer a.wg.Done()
	defer func() {
		if a.done {
			return
		}
		// runtime.Goexit in the fingerprinter or in a callback: the
		// probe's result says so, and its connections were closed by the
		// deferred calls that ran on the way out.
		r := a.r
		x := ErrorResult(r.Protocol, &DetectError{Protocol: r.Protocol, Op: a.op, Err: callbackError{name: a.name, v: ErrCallbackExited}})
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
		a.finished()
	}()
	a.probe(ctx, fp, target, scan)
	a.done = true
}

// probe runs the steps of one probe, keeping a.r current so that a Goexit
// in any of them finds what is known.
func (a *attempt) probe(ctx context.Context, fp Fingerprinter, target Target, scan string) {
	e := a.e
	info := fp.Info()
	a.op, a.name = "detect", "the fingerprinter, or a Dialer or Logger it called,"
	a.r = Result{Protocol: info.Protocol}
	var id string
	if scan != "" {
		id = newDetectionID()
		a.r.DetectionID = id
		a.fact = ProbeFact{Scan: scan, DetectionID: id, Target: target, Protocol: info.Protocol}
	}
	opts := e.options()
	if e.config.OnProbe != nil {
		a.meter = &meter{}
		opts.meter = a.meter
	}
	if info.Intrusiveness > e.config.MaxIntrusiveness {
		a.refused(target, &RefusedError{Protocol: info.Protocol, Addr: target.Addr(), By: RefusedByIntrusiveness, Err: errIntrusiveness})
		return
	}
	if e.config.Authorize != nil {
		if err := e.decide(ctx, e.probe(info, target, scan, id)); err != nil {
			a.refused(target, err)
			return
		}
	}
	var r Result
	a.op, a.name = "observer", "Observer.OnStart"
	err := e.observe(info.Protocol, "OnStart", func(o Observer) { o.OnStart(info.Protocol, target) })
	a.start = time.Now()
	if err == nil {
		if e.config.OnProbe != nil {
			f := a.fact
			f.Stage = ProbeStarted
			e.fact(f)
		}
		a.op, a.name = "detect", "the fingerprinter, or a Dialer or Logger it called,"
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
	a.settle(target, info.Protocol)
	a.finished()
}

// refused settles a probe a decision refused: nothing was sent.
func (a *attempt) refused(target Target, err error) {
	r := ErrorResult(a.r.Protocol, err)
	if a.r.DetectionID != "" {
		r.DetectionID = a.r.DetectionID
	}
	a.r = r
	a.fact.Stage = ProbeRefused
	if a.e.config.OnProbe != nil {
		f := a.fact
		f.Err = err
		a.e.fact(f)
	}
	a.settle(target, r.Protocol)
}

// settle logs the result and hands it to OnResult.
func (a *attempt) settle(target Target, p Protocol) {
	e := a.e
	if e.config.Logger != nil {
		a.op, a.name = "logger", "Logger.Debugf"
		r := a.r
		if err := callback(p, "logger", "Logger.Debugf", func() {
			e.config.Logger.Debugf("otfp: %s %s: %s", target, p.Slug(), r)
		}); err != nil {
			a.r = failed(a.r, err)
		}
	}
	a.op, a.name = "observer", "Observer.OnResult"
	r := a.r
	if err := e.observe(p, "OnResult", func(o Observer) { o.OnResult(r) }); err != nil {
		a.r = failed(a.r, err)
	}
}

// finished reports the settled result of a probe no decision refused.
func (a *attempt) finished() {
	if a.e.config.OnProbe == nil || a.fact.Stage == ProbeRefused {
		return
	}
	f := a.fact
	f.Stage, f.Err = ProbeFinished, a.r.Error
	f.Matched, f.Confidence, f.Duration = a.r.Matched, a.r.Confidence, a.r.Duration
	if a.meter != nil {
		f.Counts = a.meter.counts()
	}
	a.e.fact(f)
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
			e.skip(scan, target, info, why)
			continue
		}
		if !e.wait(ctx, n) {
			e.cancelled(scan, target, plan[i:])
			break
		}
		n++
		r := e.run(ctx, fp, target, scan)
		results = append(results, r)
		if !stopped {
			stopped, refine, why = e.stopAfter(r, target)
		}
	}
	return results
}

// cancelled reports the probes a scan did not start because its context
// ended.
func (e *Engine) cancelled(scan string, target Target, rest []Fingerprinter) {
	if e.config.OnProbe == nil {
		return
	}
	for _, fp := range rest {
		e.skip(scan, target, fp.Info(), SkipCancelled)
	}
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
		go func(i int, fp Fingerprinter) {
			defer wg.Done()
			defer cancel()
			if sem != nil {
				defer func() { <-sem }()
			}
			r := e.run(fctx, fp, target, scan)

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
			if stop, ref, reason := e.stopAfter(r, target); stop {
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
