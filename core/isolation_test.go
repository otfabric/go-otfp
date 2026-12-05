// SPDX-License-Identifier: MIT

package core_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/otfabric/go-otfp/core"
	"github.com/otfabric/go-otfp/internal/chaos"
)

// Callback isolation rows (otfabric/engineering standards/concurrency.md,
// C1 to C12; TESTING.md "Callback isolation"). The application code is
// gated: it reports entry on a channel and blocks until the test opens the
// gate, so every assertion follows an event, not a sleep. Every wait that
// could hang has a bound, which only safeguards.

const bound = 5 * time.Second

var loopback = Target{Host: "127.0.0.1", Port: 502}

// facts collects ProbeFacts.
type facts struct {
	mu  sync.Mutex
	got []ProbeFact
}

func (f *facts) on(x ProbeFact) {
	f.mu.Lock()
	f.got = append(f.got, x)
	f.mu.Unlock()
}

func (f *facts) of(stage ProbeStage) []ProbeFact {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []ProbeFact
	for _, x := range f.got {
		if x.Stage == stage {
			out = append(out, x)
		}
	}
	return out
}

// gate is the application's blocking point.
type gate struct {
	entered chan struct{} // receives one value per entry
	release chan struct{}
	once    sync.Once
	entries atomic.Int64
}

func newGate() *gate {
	return &gate{entered: make(chan struct{}, 64), release: make(chan struct{})}
}

func (g *gate) block() {
	g.entries.Add(1)
	g.entered <- struct{}{}
	<-g.release
}

func (g *gate) open() { g.once.Do(func() { close(g.release) }) }

func (g *gate) wait(t *testing.T, what string) {
	t.Helper()
	select {
	case <-g.entered:
	case <-time.After(bound):
		t.Fatalf("%s was not entered within %v", what, bound)
	}
}

// waitAbandoned waits until no abandoned call of e is running.
func waitAbandoned(t *testing.T, e *Engine) {
	t.Helper()
	settleAbandoned(t, e, 0)
}

// settleAbandoned waits until n abandoned calls of e are running. A probe
// abandoned while it waits for an abandoned call of its own counts until it
// sees that and returns, shortly after.
func settleAbandoned(t *testing.T, e *Engine, n int) {
	t.Helper()
	deadline := time.Now().Add(bound)
	for e.Stats().Abandoned != n {
		if time.Now().After(deadline) {
			t.Fatalf("%d abandoned calls running after %v, want %d", e.Stats().Abandoned, bound, n)
		}
		time.Sleep(time.Millisecond) // polling a condition with a deadline
	}
}

// detectAsync runs Detect on a goroutine of the test.
func detectAsync(e *Engine, ctx context.Context, p Protocol) <-chan Result {
	ch := make(chan Result, 1)
	go func() {
		r, _ := e.Detect(ctx, loopback, p)
		ch <- r
	}()
	return ch
}

func recvResult(t *testing.T, ch <-chan Result, what string) Result {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(bound):
		t.Fatalf("%s did not return within %v", what, bound)
	}
	return Result{}
}

// blockingObserver blocks OnStart or OnResult of one protocol on a gate.
type blockingObserver struct {
	p             Protocol
	start, result *gate
	results       atomic.Int64
}

func (o *blockingObserver) OnStart(p Protocol, _ Target) {
	if p == o.p && o.start != nil {
		o.start.block()
	}
}

func (o *blockingObserver) OnResult(r Result) {
	if r.Protocol == o.p {
		o.results.Add(1)
		if o.result != nil {
			o.result.block()
		}
	}
}

// blockingLogger blocks its first Debugf on a gate, the later ones not: the
// first comes from the probe the test starts first.
type blockingLogger struct {
	Logger
	g     *gate
	first *atomic.Bool
}

func (l blockingLogger) Debugf(string, ...any) {
	if l.first.CompareAndSwap(false, true) {
		l.g.block()
	}
}

// gatedFP blocks in Detect on a gate, ignoring its context, then matches.
type gatedFP struct {
	info  Info
	g     *gate
	calls atomic.Int64
}

func (f *gatedFP) Info() Info { return f.info }
func (f *gatedFP) Detect(context.Context, Target, Options) (Result, error) {
	f.calls.Add(1)
	if f.g != nil {
		f.g.block()
	}
	return Match(f.info.Protocol, ConfidenceHigh, "late"), nil
}

// dialingFP dials through the engine's Dialer.
type dialingFP struct{ info Info }

func (f dialingFP) Info() Info { return f.info }
func (f dialingFP) Detect(ctx context.Context, t Target, o Options) (Result, error) {
	c, err := o.Dial(ctx, "tcp", t.Addr(), time.Second)
	if err != nil {
		return Result{}, err
	}
	_ = c.Close()
	return NoMatch(f.info.Protocol), nil
}

var (
	modbusInfo = Info{Protocol: ProtocolModbus, Network: TCP, Priority: 1}
	s7Info     = Info{Protocol: ProtocolS7, Network: TCP, Priority: 2}
)

// TestC01BlockingCallbackEndsAtTheContext: application code of a probe
// that blocks and ignores cancellation holds its probe until the probe's
// context ends, and no longer: Detect returns then, with an error wrapping
// ErrAbandoned and the context's error (a refusal for a pending decision),
// the blocked call stays counted in Stats until it returns, and meanwhile
// another probe on the same engine runs (OTFP-1, OTFP-2). An observer that
// blocks (OnResult, the Logger, OnProbe) holds nothing: Detect returns at
// once with the probe's result. After the call returns, nothing more of
// the probe runs (C7) and no goroutine remains (C11 analogue: the engine
// has no Close).
func TestC01BlockingCallbackEndsAtTheContext(t *testing.T) {
	cases := []struct {
		name   string
		config func(g *gate, fp *gatedFP) EngineConfig
		fpGate bool // the fingerprinter is the blocking code
		want   []error
		result bool // the result OnResult was given stands
		// observed: the blocking code is an observation, which no probe
		// waits for.
		observed bool
	}{
		{name: "Observer.OnStart", config: func(g *gate, _ *gatedFP) EngineConfig {
			return EngineConfig{Observer: &blockingObserver{p: ProtocolModbus, start: g}}
		}, want: []error{ErrAbandoned, context.Canceled}},
		{name: "Observer.OnResult", config: func(g *gate, _ *gatedFP) EngineConfig {
			return EngineConfig{Observer: &blockingObserver{p: ProtocolModbus, result: g}, OnProbe: (&facts{}).on}
		}, result: true, observed: true},
		{name: "Logger", config: func(g *gate, _ *gatedFP) EngineConfig {
			return EngineConfig{Logger: blockingLogger{Logger: NopLogger(), g: g, first: new(atomic.Bool)}}
		}, result: true, observed: true},
		{name: "OnProbe", config: func(g *gate, _ *gatedFP) EngineConfig {
			return EngineConfig{OnProbe: func(f ProbeFact) {
				if f.Stage == ProbeStarted && f.Protocol == ProtocolModbus {
					g.block()
				}
			}}
		}, result: true, observed: true},
		{name: "Authorize", config: func(g *gate, _ *gatedFP) EngineConfig {
			return EngineConfig{Authorize: func(_ context.Context, p Probe) error {
				if p.Protocol == ProtocolModbus {
					g.block()
				}
				return nil
			}}
		}, want: []error{ErrRefused, ErrLateDecision, context.Canceled}},
		{name: "fingerprinter", fpGate: true, config: func(*gate, *gatedFP) EngineConfig { return EngineConfig{} },
			want: []error{ErrAbandoned, context.Canceled}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := chaos.Snapshot()
			g := newGate()
			fp := &gatedFP{info: modbusInfo}
			if tc.fpGate {
				fp.g = g
			}
			other := &gatedFP{info: s7Info}
			e := NewEngine(NewRegistry().MustRegister(fp, other), tc.config(g, fp))

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			blocked := detectAsync(e, ctx, ProtocolModbus)
			g.wait(t, tc.name)

			// Unrelated progress: another probe of the same engine.
			if r := recvResult(t, detectAsync(e, context.Background(), ProtocolS7), "the other probe"); !r.Matched {
				t.Fatalf("the other probe: %+v", r)
			}
			if tc.observed {
				// Detect did not wait for the observer.
				if r := recvResult(t, blocked, "Detect with a blocked observer"); !r.Matched || r.Error != nil {
					t.Errorf("result %+v (%v), want the probe's match", r, r.Error)
				}
				g.open()
				flush(t, e)
				waitAbandoned(t, e)
				base.Check(t)
				return
			}
			cancel()
			r := recvResult(t, blocked, "Detect after its context ended")
			if tc.result {
				if !r.Matched || r.Error != nil {
					t.Errorf("result %+v, want the result the callback was given", r)
				}
			}
			for _, w := range tc.want {
				if !errors.Is(r.Error, w) {
					t.Errorf("result error %v, want %v", r.Error, w)
				}
			}
			if errors.Is(r.Error, ErrAbandoned) && !strings.Contains(r.Error.Error(), tc.name+" had not returned") &&
				!strings.Contains(r.Error.Error(), "it called, had not returned") {
				t.Errorf("result error %q does not name the step that had not returned", r.Error)
			}
			// Only the blocked callback stays abandoned.
			settleAbandoned(t, e, 1)

			g.open()
			waitAbandoned(t, e)
			// The probe calls nothing more once abandoned: a fingerprinter
			// that was not running is not called late.
			if !tc.fpGate && !tc.result && fp.calls.Load() != 0 {
				t.Errorf("the fingerprinter ran %d times after the probe was abandoned", fp.calls.Load())
			}
			base.Check(t)
		})
	}
}

// TestC01DialerIgnoringItsContext: a Dialer that blocks and ignores its
// context holds its probe until the probe's context ends, and no longer.
func TestC01DialerIgnoringItsContext(t *testing.T) {
	base := chaos.Snapshot()
	g := newGate()
	e := NewEngine(NewRegistry().MustRegister(dialingFP{info: modbusInfo}), EngineConfig{
		Dialer: func(context.Context, string, string) (net.Conn, error) {
			g.block()
			return nil, errors.New("refused by the test")
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	blocked := detectAsync(e, ctx, ProtocolModbus)
	g.wait(t, "the Dialer")
	cancel()
	r := recvResult(t, blocked, "Detect")
	if !errors.Is(r.Error, ErrAbandoned) || !errors.Is(r.Error, context.Canceled) || e.Stats().Abandoned != 1 {
		t.Errorf("result %v, %d abandoned", r.Error, e.Stats().Abandoned)
	}
	g.open()
	waitAbandoned(t, e)
	base.Check(t)
}

// TestC05AtCapacityRefusesPromptly: with MaxAbandoned calls abandoned and
// still running, a new probe is refused at once, without calling any
// application code, and its fact is dropped and counted.
func TestC05AtCapacityRefusesPromptly(t *testing.T) {
	base := chaos.Snapshot()
	g := newGate()
	var facts atomic.Int64
	obs := &blockingObserver{p: ProtocolModbus, start: g}
	e := NewEngine(NewRegistry().MustRegister(&gatedFP{info: modbusInfo}), EngineConfig{
		MaxAbandoned: 2, Observer: obs,
		OnProbe: func(f ProbeFact) {
			if f.Stage != ProbeStarted {
				facts.Add(1)
			}
		},
	})
	for i := range 2 {
		ctx, cancel := context.WithCancel(context.Background())
		ch := detectAsync(e, ctx, ProtocolModbus)
		g.wait(t, "OnStart")
		cancel()
		recvResult(t, ch, "an abandoned Detect")
		// The facts that follow the context's end are delivered without
		// being waited for, and count until delivered.
		settleAbandoned(t, e, i+1)
	}
	flush(t, e)
	waitFacts, dropped := facts.Load(), e.Stats().DroppedFacts
	start := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := recvResult(t, detectAsync(e, ctx, ProtocolModbus), "Detect at capacity")
	var re *RefusedError
	if !errors.As(r.Error, &re) || re.By != RefusedByCapacity || !errors.Is(r.Error, ErrCapacity) {
		t.Fatalf("Detect at capacity = %v; want a refusal by capacity", r.Error)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("the refusal took %v", d)
	}
	flush(t, e)
	st := e.Stats()
	// The refusal's fact is delivered: observations have a budget of their
	// own, which the abandoned probes do not use.
	if obs.start.entries.Load() != 2 || st.RefusedAtCapacity != 1 || st.DroppedFacts != dropped || facts.Load() != waitFacts+1 {
		t.Errorf("OnStart entered %d times (want 2), stats %+v (dropped before %d), facts %d -> %d",
			obs.start.entries.Load(), st, dropped, waitFacts, facts.Load())
	}
	g.open()
	waitAbandoned(t, e)
	if r, _ := e.Detect(context.Background(), loopback, ProtocolModbus); !r.Matched {
		t.Errorf("after the abandoned calls returned: %+v", r)
	}
	base.Check(t)
}

// TestC06RepeatedAbandonsStayBounded: scans that keep ending while a
// callback ignores cancellation leave at most MaxAbandoned calls running,
// across scans; the rest are refused.
func TestC06RepeatedAbandonsStayBounded(t *testing.T) {
	base := chaos.Snapshot()
	g := newGate()
	const max = 4
	e := NewEngine(NewRegistry().MustRegister(&gatedFP{info: modbusInfo, g: g}), EngineConfig{MaxAbandoned: max})
	refused := 0
	for range 40 {
		ctx, cancel := context.WithCancel(context.Background())
		ch := detectAsync(e, ctx, ProtocolModbus)
		select {
		case <-g.entered:
			cancel()
			recvResult(t, ch, "an abandoned Detect")
		case r := <-ch:
			cancel()
			if !errors.Is(r.Error, ErrCapacity) {
				t.Fatalf("a Detect that did not enter the fingerprinter: %v", r.Error)
			}
			refused++
		case <-time.After(bound):
			t.Fatal("Detect neither entered the fingerprinter nor returned")
		}
		if n := e.Stats().Abandoned; n > max {
			t.Fatalf("%d abandoned calls, more than %d", n, max)
		}
	}
	if g.entries.Load() != max || refused != 40-max || e.Stats().RefusedAtCapacity != uint64(40-max) {
		t.Errorf("%d entries, %d refused, stats %+v", g.entries.Load(), refused, e.Stats())
	}
	g.open()
	waitAbandoned(t, e)
	base.Check(t)
}

// TestC07LateResultIsNotReported: a fingerprinter that returns after its
// probe was abandoned reports nothing: OnResult is not called with its
// result and OnProbe gets one ProbeFinished fact, the abandoned one.
func TestC07LateResultIsNotReported(t *testing.T) {
	g := newGate()
	obs := &blockingObserver{p: ProtocolModbus}
	fs := &facts{}
	e := NewEngine(NewRegistry().MustRegister(&gatedFP{info: modbusInfo, g: g}), EngineConfig{Observer: obs, OnProbe: fs.on})
	ctx, cancel := context.WithCancel(context.Background())
	ch := detectAsync(e, ctx, ProtocolModbus)
	g.wait(t, "the fingerprinter")
	cancel()
	r := recvResult(t, ch, "Detect")
	g.open()
	waitAbandoned(t, e)
	fin := fs.of(ProbeFinished)
	if r.Matched || obs.results.Load() != 0 || len(fin) != 1 || fin[0].Matched || !errors.Is(fin[0].Err, ErrAbandoned) ||
		fin[0].DetectionID != r.DetectionID {
		t.Errorf("result %+v, %d OnResult calls, finished facts %+v", r, obs.results.Load(), fin)
	}
}

// infoFP's Info calls back into its registry.
type infoFP struct {
	info Info
	call func()
}

func (f *infoFP) Info() Info {
	if f.call != nil {
		f.call()
	}
	return f.info
}
func (f *infoFP) Detect(context.Context, Target, Options) (Result, error) {
	return NoMatch(f.info.Protocol), nil
}

// TestC02InfoReentersTheRegistry: an Info that calls Register and Get on
// its own registry does not deadlock (OTFP-3): the registry calls no Info
// with its lock held.
func TestC02InfoReentersTheRegistry(t *testing.T) {
	reg := NewRegistry()
	a := &infoFP{info: modbusInfo}
	var reentered atomic.Int64
	a.call = func() {
		reentered.Add(1)
		_ = reg.Get(ProtocolS7, TCP)
		_ = reg.Register(&infoFP{info: Info{Protocol: ProtocolBACnet, Network: UDP}})
	}
	done := make(chan error, 1)
	go func() {
		// Register calls Info once, with no lock held: it may re-enter.
		err := errors.Join(reg.Register(a), reg.Register(&infoFP{info: s7Info}))
		_ = reg.Get(ProtocolModbus, TCP)
		r, derr := NewEngine(reg, EngineConfig{}).Detect(context.Background(), loopback, ProtocolModbus)
		if derr == nil && r.Protocol != ProtocolModbus {
			derr = errors.New("wrong protocol")
		}
		done <- errors.Join(err, derr)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(bound):
		t.Fatal("Register, Get and Detect did not return: an Info that re-enters the registry deadlocks")
	}
	if reentered.Load() == 0 || reg.Get(ProtocolS7, TCP) == nil || reg.Get(ProtocolBACnet, UDP) == nil {
		t.Errorf("Info re-entered %d times; S7 %v, BACnet %v", reentered.Load(), reg.Get(ProtocolS7, TCP), reg.Get(ProtocolBACnet, UDP))
	}
}

// asErr is an application error whose As method runs application code.
type asErr struct{ as func() }

func (e asErr) Error() string { return "application error" }
func (e asErr) As(any) bool {
	e.as()
	return false
}

// errFP returns an asErr once start is closed.
type errFP struct {
	info  Info
	start chan struct{}
	as    func()
}

func (f errFP) Info() Info { return f.info }
func (f errFP) Detect(context.Context, Target, Options) (Result, error) {
	if f.start != nil {
		<-f.start
	}
	return Result{}, asErr{as: f.as}
}

// TestC03ErrorMethodsRunOutsideTheScanLock: in a parallel scan, the
// engine inspects a probe's error (StopOnRefused) before it takes the
// scan's lock (OTFP-4): an error whose As blocks does not hold up another
// probe's inspection.
func TestC03ErrorMethodsRunOutsideTheScanLock(t *testing.T) {
	g := newGate()
	aIn := make(chan struct{})
	var aOnce sync.Once
	bIn := make(chan struct{}, 1)
	a := errFP{info: modbusInfo, as: func() { aOnce.Do(func() { close(aIn) }); g.block() }}
	b := errFP{info: s7Info, start: aIn, as: func() {
		select {
		case bIn <- struct{}{}:
		default:
		}
	}}
	e := NewEngine(NewRegistry().MustRegister(a, b), EngineConfig{Parallel: true, StopOnRefused: true})
	done := make(chan Report, 1)
	go func() {
		rep, _ := e.Scan(context.Background(), loopback)
		done <- rep
	}()
	g.wait(t, "the first error's As")
	select {
	case <-bIn:
	case <-time.After(bound):
		g.open()
		t.Fatal("the second probe's error was not inspected while the first one's As blocked: the scan's lock is held across it")
	}
	g.open()
	select {
	case rep := <-done:
		if len(rep.Results) != 2 {
			t.Errorf("%d results", len(rep.Results))
		}
	case <-time.After(bound):
		t.Fatal("Scan did not return")
	}
}

// errLogger records Errorf.
type errLogger struct {
	Logger
	mu  sync.Mutex
	got []string
}

func (l *errLogger) Errorf(f string, a ...any) {
	l.mu.Lock()
	l.got = append(l.got, fmt.Sprintf(f, a...))
	l.mu.Unlock()
}

// TestC10PanickingErrorMethodInAParallelScan: in a parallel scan, a method
// of a probe's error that panics while the engine inspects it ends neither
// the process nor the scan: the probe's result is kept, the other probe's
// result is there, and the panic is counted and reported to the Logger
// with its stack.
func TestC10PanickingErrorMethodInAParallelScan(t *testing.T) {
	type boom struct{}
	a := errFP{info: modbusInfo, as: func() { panic(boom{}) }}
	b := errFP{info: s7Info, as: func() {}}
	log := &errLogger{Logger: NopLogger()}
	e := NewEngine(NewRegistry().MustRegister(a, b), EngineConfig{Parallel: true, StopOnRefused: true, Logger: log})
	// Without a Logger the panic is counted only.
	quiet := NewEngine(NewRegistry().MustRegister(a, b), EngineConfig{Parallel: true, StopOnRefused: true})
	if _, err := quiet.Scan(context.Background(), loopback); err != nil || quiet.Stats().RecoveredPanics != 1 {
		t.Errorf("without a Logger: %v, %+v", err, quiet.Stats())
	}
	done := make(chan Report, 1)
	go func() {
		rep, _ := e.Scan(context.Background(), loopback)
		done <- rep
	}()
	var rep Report
	select {
	case rep = <-done:
	case <-time.After(bound):
		t.Fatal("Scan did not return")
	}
	got := map[Protocol]Result{}
	for _, r := range rep.Results {
		got[r.Protocol] = r
	}
	var ae asErr
	if len(rep.Results) != 2 || !errors.As(got[ProtocolS7].Error, &ae) || got[ProtocolModbus].Error == nil {
		t.Errorf("results %+v", rep.Results)
	}
	if n := e.Stats().RecoveredPanics; n != 1 {
		t.Errorf("%d recovered panics, want 1", n)
	}
	flush(t, e)
	log.mu.Lock()
	defer log.mu.Unlock()
	if len(log.got) != 1 || !strings.Contains(log.got[0], "panicked") || !strings.Contains(log.got[0], "goroutine") {
		t.Errorf("Logger.Errorf got %q, want the panic with its stack", log.got)
	}
}

// TestC07ContextEndedBeforeTheProbe: a probe whose context ended before it
// started calls no application code: its result has the context's error and
// its fact is a ProbeSkipped with SkipCancelled.
func TestC07ContextEndedBeforeTheProbe(t *testing.T) {
	fp := &gatedFP{info: modbusInfo}
	fs := &facts{}
	e := NewEngine(NewRegistry().MustRegister(fp), EngineConfig{OnProbe: fs.on})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, err := e.Detect(ctx, loopback, ProtocolModbus)
	var de *DetectError
	if err != nil || !errors.As(r.Error, &de) || !errors.Is(r.Error, context.Canceled) || fp.calls.Load() != 0 {
		t.Errorf("Detect = %v, %v; %d fingerprinter calls", r.Error, err, fp.calls.Load())
	}
	flush(t, e)
	if sk := fs.of(ProbeSkipped); len(sk) != 1 || sk[0].Skip != SkipCancelled {
		t.Errorf("skipped facts %+v, want one SkipCancelled", sk)
	}
}

// TestStatsOfAnEngineWithoutBudget: the zero Engine and a nil *Engine have
// no accounting.
func TestStatsOfAnEngineWithoutBudget(t *testing.T) {
	var nilEngine *Engine
	if (nilEngine.Stats() != EngineStats{}) || ((&Engine{}).Stats() != EngineStats{}) {
		t.Error("Stats of a nil or zero Engine is not empty")
	}
}

// flush waits for the observations e queued: they are delivered on the
// engine's lane, possibly after Scan or Detect returned.
func flush(t testing.TB, e *Engine) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), bound)
	defer cancel()
	if err := e.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}
}
