// SPDX-License-Identifier: MIT

package core_test

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	. "github.com/otfabric/go-otfp/core"
	"github.com/otfabric/go-otfp/internal/wire"
)

// fakeHour bounds the synctest tests: a Scan that has not returned after it
// in fake time does not return.
const fakeHour = time.Hour

// onProbeGoroutine reports whether the caller runs on the goroutine a
// parallel scan starts for a probe (not the goroutine that called Scan, and
// not a job of the engine).
func onProbeGoroutine() bool {
	s := string(debug.Stack())
	return strings.Contains(s, "(*Engine).runParallel.func") && !strings.Contains(s, "(*attempt).run")
}

// laterInfo is a fingerprinter whose Info runs hook after registration and
// counts its calls.
type laterInfo struct {
	info       Info
	registered atomic.Bool
	hook       func()
	infos      atomic.Int64
	calls      atomic.Int64
}

func (f *laterInfo) Info() Info {
	f.infos.Add(1)
	if f.registered.Load() && f.hook != nil {
		f.hook()
	}
	return f.info
}

func (f *laterInfo) Detect(context.Context, Target, Options) (Result, error) {
	f.calls.Add(1)
	return NoMatch(f.info.Protocol), nil
}

func registered(t *testing.T, fps ...*laterInfo) *Registry {
	t.Helper()
	reg := NewRegistry()
	for _, fp := range fps {
		if err := reg.Register(fp); err != nil {
			t.Fatal(err)
		}
		fp.registered.Store(true)
	}
	return reg
}

// scanWithin runs Scan on a goroutine and reports what it returned, whether
// it returned within fakeHour, and whether the goroutine that called it
// ended inside it (runtime.Goexit).
func scanWithin(e *Engine, ctx context.Context) (rep Report, returned, exited bool) {
	type out struct {
		rep Report
		ok  bool
	}
	ch := make(chan out, 1)
	go func() {
		ok := false
		var r Report
		defer func() { ch <- out{r, ok} }()
		r, _ = e.Scan(ctx, loopback)
		ok = true
	}()
	select {
	case o := <-ch:
		return o.rep, o.ok, !o.ok
	case <-time.After(fakeHour):
		return Report{}, false, false
	}
}

// Fingerprinter.Info is application code: the registry calls it once, at
// Register, and the engine goes by what it returned. An Info that would
// block, panic or end its goroutine afterwards, on the goroutine of Scan
// or on a probe's goroutine of a parallel scan, has no effect.
func TestInfoIsCalledOnlyAtRegister(t *testing.T) {
	if os.Getenv("OTFP_TEST_INFO_PANICS") == "1" {
		// Child process: an Info that panics on a probe's goroutine.
		a := &laterInfo{info: modbusInfo, hook: func() {
			if onProbeGoroutine() {
				panic("Info of the application panicked")
			}
		}}
		e := NewEngine(registered(t, a), EngineConfig{Parallel: true})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = e.Scan(ctx, loopback)
		_, _ = os.Stdout.WriteString("child: Scan returned\n")
		return
	}

	t.Run("called once", func(t *testing.T) {
		a := &laterInfo{info: modbusInfo, hook: func() {}}
		b := &laterInfo{info: s7Info, hook: func() {}}
		reg := registered(t, a, b)
		for _, parallel := range []bool{false, true} {
			e := NewEngine(reg, EngineConfig{Parallel: parallel, OnProbe: func(ProbeFact) {}})
			if _, err := e.Scan(context.Background(), loopback); err != nil {
				t.Fatal(err)
			}
			if _, err := e.Detect(context.Background(), loopback, ProtocolS7); err != nil {
				t.Fatal(err)
			}
			if _, err := e.Plan(loopback); err != nil {
				t.Fatal(err)
			}
		}
		_ = reg.Plan(loopback)
		_ = reg.Protocols()
		if a.infos.Load() != 1 || b.infos.Load() != 1 {
			t.Errorf("Info called %d and %d times; want once each, at Register", a.infos.Load(), b.infos.Load())
		}
	})

	t.Run("blocks sequential", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			a := &laterInfo{info: modbusInfo, hook: func() { <-release }}
			e := NewEngine(registered(t, a), EngineConfig{})
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			rep, returned, _ := scanWithin(e, ctx)
			close(release)
			synctest.Wait()
			if !returned || len(rep.Results) != 1 || a.calls.Load() != 1 {
				t.Errorf("returned %v, results %v, fingerprinter called %d times: an Info that would block after Register held the scan", returned, rep.Results, a.calls.Load())
			}
		})
	})

	t.Run("blocks parallel", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			a := &laterInfo{info: modbusInfo, hook: func() {
				if onProbeGoroutine() {
					<-release
				}
			}}
			e := NewEngine(registered(t, a), EngineConfig{Parallel: true})
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			rep, returned, _ := scanWithin(e, ctx)
			close(release)
			synctest.Wait()
			if !returned || len(rep.Results) != 1 {
				t.Errorf("returned %v, results %v: an Info that would block on a probe's goroutine held the parallel scan", returned, rep.Results)
			}
		})
	})

	t.Run("goexit parallel", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			a := &laterInfo{info: modbusInfo, hook: func() {
				if onProbeGoroutine() {
					runtime.Goexit()
				}
			}}
			b := &laterInfo{info: s7Info}
			e := NewEngine(registered(t, a, b), EngineConfig{Parallel: true})
			rep, returned, _ := scanWithin(e, context.Background())
			synctest.Wait()
			if !returned || len(rep.Results) != 2 {
				t.Errorf("returned %v, results %v: want both probes' results", returned, rep.Results)
			}
		})
	})

	t.Run("goexit sequential", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			a := &laterInfo{info: modbusInfo, hook: runtime.Goexit}
			e := NewEngine(registered(t, a), EngineConfig{})
			_, returned, exited := scanWithin(e, context.Background())
			synctest.Wait()
			if exited || !returned {
				t.Errorf("returned %v, the caller's goroutine ended %v: an Info that would end its goroutine after Register ended the caller's", returned, exited)
			}
		})
	})

	t.Run("panic parallel", func(t *testing.T) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestInfoIsCalledOnlyAtRegister$", "-test.count=1")
		cmd.Env = append(os.Environ(), "OTFP_TEST_INFO_PANICS=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "child: Scan returned") {
			first := string(out)
			if i := strings.Index(first, "\n\n"); i > 0 {
				first = first[:i]
			}
			t.Errorf("an Info that would panic on a probe's goroutine ended the process (%v):\n%s", err, first)
		}
	})
}

// countedFP returns res and counts its calls.
type countedFP struct {
	info  Info
	res   Result
	calls atomic.Int64
}

func (f *countedFP) Info() Info { return f.info }
func (f *countedFP) Detect(context.Context, Target, Options) (Result, error) {
	f.calls.Add(1)
	return f.res, nil
}

type failingResult struct {
	p    Protocol
	exit bool
}

func (failingResult) OnStart(Protocol, Target) {}
func (o failingResult) OnResult(r Result) {
	if r.Protocol == o.p {
		if o.exit {
			runtime.Goexit()
		}
		panic("observer failed")
	}
}

type panickingLogger struct{ Logger }

func (panickingLogger) Debugf(string, ...any) { panic("logger failed") }

// blockingResult is an Observer whose OnResult blocks until release.
type blockingResult struct{ release chan struct{} }

func (blockingResult) OnStart(Protocol, Target) {}
func (o blockingResult) OnResult(Result)        { <-o.release }

// An observer that fails or blocks changes no outcome: a match at full
// confidence stays the probe's result and stops the scan early, the next
// fingerprinter is not sent, and Report.Best is that match. The failure is
// counted (FailedObservations, AbandonedObservations).
func TestObserverFailureKeepsTheOutcome(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  func(*EngineConfig, chan struct{})
	}{
		{"OnResult panics", func(c *EngineConfig, _ chan struct{}) { c.Observer = failingResult{p: ProtocolModbus} }},
		{"OnResult exits", func(c *EngineConfig, _ chan struct{}) { c.Observer = failingResult{p: ProtocolModbus, exit: true} }},
		{"Logger panics", func(c *EngineConfig, _ chan struct{}) { c.Logger = panickingLogger{NopLogger()} }},
		{"OnResult blocks", func(c *EngineConfig, release chan struct{}) {
			c.Observer = blockingResult{release: release}
			c.ProbeTimeout = 5 * time.Second
		}},
	} {
		for _, parallel := range []bool{false, true} {
			name := c.name + map[bool]string{false: " sequential", true: " parallel"}[parallel]
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					release := make(chan struct{})
					defer synctest.Wait()
					defer close(release)
					a := &countedFP{info: modbusInfo, res: Match(ProtocolModbus, ConfidenceCertain, "matched")}
					b := &countedFP{info: s7Info, res: Match(ProtocolS7, ConfidenceMedium, "weaker")}
					cfg := DefaultEngineConfig() // EarlyStop at ConfidenceHigh
					cfg.Parallel, cfg.MaxConcurrency = parallel, 1
					c.cfg(&cfg, release)
					e := NewEngine(NewRegistry().MustRegister(a, b), cfg)
					rep, returned, _ := scanWithin(e, context.Background())
					if !returned {
						t.Fatal("Scan has not returned")
					}
					// The observations are delivered on the engine's lane: a
					// blocked one is abandoned at the target's timeout.
					time.Sleep(DefaultTimeout + time.Second)
					synctest.Wait()
					st := e.Stats()
					if n := b.calls.Load(); n != 0 {
						t.Errorf("the second fingerprinter was sent %d time(s): the early stop was lost", n)
					}
					var ra Result
					for _, r := range rep.Results {
						if r.Protocol == ProtocolModbus {
							ra = r
						}
					}
					if !ra.Matched || ra.Error != nil || ra.Confidence != ConfidenceCertain {
						t.Errorf("the matched probe is reported as %v (%v)", ra, ra.Error)
					}
					if rep.Best.Protocol != ProtocolModbus {
						t.Errorf("Report.Best = %v, want Modbus", rep.Best.Protocol)
					}
					if strings.HasSuffix(c.name, "blocks") {
						if st.AbandonedObservations != 1 || st.Abandoned != 1 || st.RefusedAtCapacity != 0 {
							t.Errorf("stats %+v: want one abandoned observation", st)
						}
					} else if st.FailedObservations == 0 {
						t.Errorf("stats %+v: the failure is not counted", st)
					}
				})
			})
		}
	}
}

// Observations have a budget of their own: OnProbe calls the engine stopped
// waiting for never refuse a probe, of this target or another.
func TestAbandonedObservationsRefuseNoProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		a := &countedFP{info: modbusInfo, res: NoMatch(ProtocolModbus)}
		e := NewEngine(NewRegistry().MustRegister(a), EngineConfig{MaxAbandoned: 2, OnProbe: func(f ProbeFact) {
			if f.Target.Port == 502 && f.Stage == ProbeStarted {
				<-release // the sink for this target stalls
			}
		}})
		for range 3 {
			_, _ = e.Detect(context.Background(), loopback, ProtocolModbus) // port 502
			// No probe waits for its facts: the lane abandons a blocked
			// delivery at the target's timeout.
			time.Sleep(DefaultTimeout + time.Second)
			synctest.Wait()
		}
		synctest.Wait()
		other := loopback
		other.Port = 1502
		before := a.calls.Load()
		r, _ := e.Detect(context.Background(), other, ProtocolModbus)
		ran := a.calls.Load() - before
		st := e.Stats()
		close(release)
		synctest.Wait()
		if ran != 1 || errors.Is(r.Error, ErrCapacity) {
			t.Errorf("a probe of another target: fingerprinter ran %d time(s), result %v", ran, r.Error)
		}
		if st.AbandonedObservations != 2 || st.RefusedAtCapacity != 0 || st.DroppedFacts == 0 {
			t.Errorf("stats %+v: want 2 abandoned observations (the bound), facts dropped past it, no refusal", st)
		}
		if got := e.Stats(); got.Abandoned != 0 {
			t.Errorf("after release: %+v", got)
		}
	})
}

// hookConn is a connection whose SetDeadline runs setDeadline first.
type hookConn struct {
	net.Conn
	setDeadline func()
}

func (c *hookConn) SetDeadline(t time.Time) error {
	c.setDeadline()
	return c.Conn.SetDeadline(t)
}

// sessionFP reads from a session of internal/wire until its read deadline.
type sessionFP struct{ info Info }

func (f sessionFP) Info() Info { return f.info }
func (f sessionFP) Detect(ctx context.Context, target Target, opts Options) (Result, error) {
	s, err := wire.Dial(ctx, f.info.Protocol, target, opts)
	if err != nil {
		return Result{}, err
	}
	defer s.Close() //nolint:errcheck
	_, err = s.Read(nil, 16)
	return Result{}, err
}

// The session's hook that unblocks I/O when the probe's context ends calls
// the Dialer connection's SetDeadline: while it runs it counts in
// Stats().Abandoned, under MaxAbandoned, and the session's Close waits for
// it at most one timeout.
func TestTheCancellationHookIsCounted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var inHook atomic.Int64
		dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, peer := net.Pipe()
			go func() { // a silent peer that ends when the probe closes
				_, _ = peer.Read(make([]byte, 1))
				_ = peer.Close()
			}()
			return &hookConn{Conn: c, setDeadline: func() { inHook.Add(1); <-release }}, nil
		}
		e := NewEngine(NewRegistry().MustRegister(sessionFP{info: modbusInfo}), EngineConfig{Dialer: dial, MaxAbandoned: 1})
		target := loopback
		target.Timeout = 10 * time.Second
		var refused int
		for i := range 3 {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(time.Second, cancel)
			start := time.Now()
			r, _ := e.Detect(ctx, target, ProtocolModbus)
			if errors.Is(r.Error, ErrCapacity) {
				refused++
			} else if d := time.Since(start); i > 0 || d != time.Second || !errors.Is(r.Error, context.Canceled) {
				t.Errorf("Detect %d: %v after %v; want the cancellation at 1s", i, r.Error, d)
			}
			// The probe's read ends at its deadline (one timeout), and its
			// session's Close waits at most one more timeout for the hook;
			// then the probe ends and the hook keeps running. Sleep past
			// both, so that no timer fires at the instant of the check.
			time.Sleep(3 * target.Timeout)
			synctest.Wait()
			if st := e.Stats(); st.Abandoned != 1 {
				t.Errorf("after Detect %d: stats %+v; want the running hook counted, and only it", i, st)
			}
			cancel()
		}
		blocked := inHook.Load()
		close(release)
		synctest.Wait()
		if blocked != 1 || refused != 2 {
			t.Errorf("%d hooks blocked, %d probes refused: want 1 counted (MaxAbandoned 1) and the next probes refused", blocked, refused)
		}
		// The totals keep both: the first probe, abandoned at its
		// cancellation until its session closed, and the hook.
		if got := e.Stats(); got.Abandoned != 0 || got.AbandonedTotal != 2 || got.AbandonedObservationsTotal != 0 {
			t.Errorf("after the hook returned: %+v; want Abandoned 0, AbandonedTotal 2 (the probe and the hook)", got)
		}
	})
}

type blockingStart struct{ release chan struct{} }

func (o blockingStart) OnStart(Protocol, Target) { <-o.release }
func (blockingStart) OnResult(Result)            {}

// The engine's own bound: with a context that never ends, a probe whose
// application code blocks is abandoned at ProbeTimeout, or by default at
// DefaultProbeTimeoutFactor times the target's timeout, and counted; Scan
// returns. No value disables the bound.
func TestScanWithoutDeadlineIsBounded(t *testing.T) {
	for _, c := range []struct {
		name     string
		parallel bool
		timeout  time.Duration
		want     time.Duration
	}{
		{"sequential default", false, 0, DefaultProbeTimeoutFactor * DefaultTimeout},
		{"parallel default", true, 0, DefaultProbeTimeoutFactor * DefaultTimeout},
		{"sequential set", false, 2 * time.Second, 2 * time.Second},
		{"parallel set", true, 2 * time.Second, 2 * time.Second},
		{"negative is the default", false, -1, DefaultProbeTimeoutFactor * DefaultTimeout},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				a := &countedFP{info: modbusInfo, res: NoMatch(ProtocolModbus)}
				e := NewEngine(NewRegistry().MustRegister(a), EngineConfig{Parallel: c.parallel,
					Observer: blockingStart{release: release}, ProbeTimeout: c.timeout})
				start := time.Now()
				rep, returned, _ := scanWithin(e, context.Background())
				took, st := time.Since(start), e.Stats()
				close(release)
				synctest.Wait()
				if !returned {
					t.Fatalf("Scan(context.Background()) has not returned after %v with Observer.OnStart blocked", fakeHour)
				}
				if took != c.want {
					t.Errorf("Scan returned after %v, want %v", took, c.want)
				}
				if len(rep.Results) != 1 || !errors.Is(rep.Results[0].Error, ErrAbandoned) ||
					!errors.Is(rep.Results[0].Error, context.DeadlineExceeded) || st.Abandoned != 1 || a.calls.Load() != 0 {
					t.Errorf("results %v, stats %+v, fingerprinter called %d times: want one abandoned probe, not sent", rep.Results, st, a.calls.Load())
				}
			})
		})
	}
}

// auditGate is an Observer whose OnStart panics, ends its goroutine or blocks
// for one protocol.
type auditGate struct {
	p     Protocol
	mode  string
	block chan struct{}
}

func (g auditGate) OnStart(p Protocol, _ Target) {
	if p != g.p {
		return
	}
	switch g.mode {
	case "panics":
		panic("audit unavailable")
	case "exits":
		runtime.Goexit()
	default:
		<-g.block
	}
}
func (auditGate) OnResult(Result) {}

// Observer.OnStart is an audit gate that fails closed: when it panics, ends
// its goroutine or outlasts the probe's bound, the fingerprinter is not
// called, the probe's result is an error, the probe is counted
// (FailedGates), and the other probes run.
func TestOnStartIsAnAuditGate(t *testing.T) {
	for _, mode := range []string{"panics", "exits", "blocks"} {
		for _, parallel := range []bool{false, true} {
			t.Run(mode+map[bool]string{false: " sequential", true: " parallel"}[parallel], func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					block := make(chan struct{})
					a := &countedFP{info: modbusInfo, res: Match(ProtocolModbus, ConfidenceCertain, "")}
					b := &countedFP{info: s7Info, res: Match(ProtocolS7, ConfidenceMedium, "")}
					e := NewEngine(NewRegistry().MustRegister(a, b), EngineConfig{Parallel: parallel,
						Observer: auditGate{p: ProtocolModbus, mode: mode, block: block}, ProbeTimeout: time.Second})
					rep, returned, _ := scanWithin(e, context.Background())
					close(block)
					synctest.Wait()
					if !returned || len(rep.Results) != 2 {
						t.Fatalf("returned %v, results %v", returned, rep.Results)
					}
					if a.calls.Load() != 0 || b.calls.Load() != 1 {
						t.Errorf("fingerprinters called %d and %d times; want 0 (gated) and 1", a.calls.Load(), b.calls.Load())
					}
					for _, r := range rep.Results {
						if r.Protocol != ProtocolModbus {
							continue
						}
						var de *DetectError
						if r.Matched || !errors.As(r.Error, &de) || de.Op != "observer" {
							t.Errorf("the gated probe: %v (%v); want an error of operation observer", r, r.Error)
						}
						if mode == "blocks" && !errors.Is(r.Error, ErrAbandoned) {
							t.Errorf("the gated probe: %v; want ErrAbandoned", r.Error)
						}
					}
					if rep.Best.Protocol != ProtocolS7 {
						t.Errorf("Best = %v, want S7", rep.Best.Protocol)
					}
					if st := e.Stats(); st.FailedGates != 1 {
						t.Errorf("stats %+v: want the gated probe counted (FailedGates 1)", st)
					}
				})
			})
		}
	}
}
