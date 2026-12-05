// SPDX-License-Identifier: MIT

// No probe waits for an observer (v0.15.0): log lines, OnResult and probe
// facts go to the engine's observation lane. Each test fails on v0.14.0.
// Deterministic: testing/synctest, gated callbacks, a fake-time bound of one
// hour; every gate is released before the bubble ends.

package core_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	. "github.com/otfabric/go-otfp/core"
	"github.com/otfabric/go-otfp/internal/wire"
)

const laneHour = time.Hour

// laneFP returns res and counts its calls. With session, it first records
// one exchange on a session of internal/wire, as every built-in
// fingerprinter does on each RoundTrip: that passes one line to the
// Logger of its Options.
type laneFP struct {
	info    Info
	res     Result
	session bool
	calls   atomic.Int64
}

func (f *laneFP) Info() Info { return f.info }
func (f *laneFP) Detect(ctx context.Context, target Target, opts Options) (Result, error) {
	f.calls.Add(1)
	if f.session {
		c, peer := net.Pipe()
		defer peer.Close() //nolint:errcheck
		s := wire.Wrap(ctx, f.info.Protocol, target, c, opts)
		defer s.Close() //nolint:errcheck
		s.Record("request", []byte{0x01}, []byte{0x02})
	}
	return f.res, nil
}

// matchLogger runs act for each Debugf line that contains match.
type matchLogger struct {
	match string
	act   func()
}

func (l matchLogger) Debugf(format string, args ...any) {
	if strings.Contains(fmt.Sprintf(format, args...), l.match) {
		l.act()
	}
}
func (matchLogger) Infof(string, ...any)  {}
func (matchLogger) Warnf(string, ...any)  {}
func (matchLogger) Errorf(string, ...any) {}

// blockedResults blocks OnResult for results of protocol p until release, and
// counts the calls still blocked.
type blockedResults struct {
	p       Protocol // ProtocolUnknown: every result
	release chan struct{}
	blocked *atomic.Int64
}

func (blockedResults) OnStart(Protocol, Target) {}
func (o blockedResults) OnResult(r Result) {
	if o.p == ProtocolUnknown || r.Protocol == o.p {
		o.blocked.Add(1)
		defer o.blocked.Add(-1)
		<-o.release
	}
}

func laneScan(e *Engine, ctx context.Context, target Target) (Report, bool) {
	ch := make(chan Report, 1)
	go func() {
		r, _ := e.Scan(ctx, target)
		ch <- r
	}()
	select {
	case r := <-ch:
		return r, true
	case <-time.After(laneHour):
		return Report{}, false
	}
}

func laneResult(rep Report, p Protocol) Result {
	for _, r := range rep.Results {
		if r.Protocol == p {
			return r
		}
	}
	return Result{}
}

// The Logger only observes, also where a fingerprinter logs: the built-in
// fingerprinters log every exchange (wire.Session.Record -> debugf), and
// an observer that fails or blocks never changes an outcome. Here a Logger
// that calls runtime.Goexit or blocks on the exchange line of a matching
// probe must leave the match, the early stop, the probes sent and
// Report.Best as without it, and must not use the probes' budget.
func TestLoggerInAFingerprinterOnlyObserves(t *testing.T) {
	for _, c := range []struct {
		name     string
		parallel bool
		block    bool
	}{
		{"Goexit sequential", false, false},
		{"Goexit parallel", true, false},
		{"blocks sequential", false, true},
		{"blocks parallel", true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				defer synctest.Wait()
				defer close(release)
				act := func() { runtime.Goexit() }
				if c.block {
					act = func() { <-release }
				}
				a := &laneFP{info: modbusInfo, res: Match(ProtocolModbus, ConfidenceCertain, "matched"), session: true}
				b := &laneFP{info: s7Info, res: Match(ProtocolS7, ConfidenceMedium, "weaker")}
				cfg := DefaultEngineConfig() // EarlyStop at ConfidenceHigh
				cfg.Parallel, cfg.MaxConcurrency = c.parallel, 1
				cfg.Logger = matchLogger{match: "sent 01", act: act}
				e := NewEngine(NewRegistry().MustRegister(a, b), cfg)
				target := loopback
				target.Timeout = time.Second // default probe bound 10 s
				rep, ok := laneScan(e, context.Background(), target)
				if !ok {
					t.Fatal("Scan has not returned")
				}
				ra := laneResult(rep, ProtocolModbus)
				if !ra.Matched || ra.Error != nil {
					t.Errorf("the matching probe is reported as %v (%v): a Logger line changed its result", ra, ra.Error)
				}
				if n := b.calls.Load(); n != 0 {
					t.Errorf("the second fingerprinter was sent %d time(s): the early stop was lost", n)
				}
				if rep.Best.Protocol != ProtocolModbus {
					t.Errorf("Report.Best = %v, want Modbus", rep.Best.Protocol)
				}
				if st := e.Stats(); st.Abandoned-st.AbandonedObservations != 0 {
					t.Errorf("stats %+v: a Logger call uses the probes' budget", st)
				}
			})
		})
	}
}

// A Logger that blocks on lines about one target must not
// refuse probes of another target (requirement 4: categories that must not
// starve each other have separate budgets).
func TestBlockedLoggerInAFingerprinterRefusesNoOtherTarget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		a := &laneFP{info: modbusInfo, res: NoMatch(ProtocolModbus), session: true}
		e := NewEngine(NewRegistry().MustRegister(a), EngineConfig{MaxAbandoned: 1,
			Logger: matchLogger{match: "127.0.0.1:502 request: sent", act: func() { <-release }}})
		target := loopback // port 502
		target.Timeout = time.Second
		_, _ = e.Detect(context.Background(), target, ProtocolModbus) // abandoned at the bound
		other := target
		other.Port = 1502
		before := a.calls.Load()
		r, _ := e.Detect(context.Background(), other, ProtocolModbus)
		ran, st := a.calls.Load()-before, e.Stats()
		close(release)
		synctest.Wait()
		if ran != 1 || errors.Is(r.Error, ErrCapacity) {
			t.Errorf("a probe of another target: fingerprinter ran %d time(s), result %v; stats %+v", ran, r.Error, st)
		}
	})
}

// An observer that blocks must not change which probes a scan sends
// (requirement 7). The scan has a deadline (otprobe --deadline); the
// first probe does not match, the second does. Without the observer the
// second probe is sent and is Report.Best; a blocked OnResult, engine
// Logger line or OnProbe fact of the first probe must not cost it.
func TestBlockedObserverDoesNotCancelLaterProbes(t *testing.T) {
	for _, c := range []struct {
		name     string
		parallel bool
		cfg      func(*EngineConfig, chan struct{}, *atomic.Int64)
	}{
		{"control: no observer", false, func(*EngineConfig, chan struct{}, *atomic.Int64) {}},
		{"Observer.OnResult sequential", false, func(c *EngineConfig, r chan struct{}, n *atomic.Int64) {
			c.Observer = blockedResults{p: ProtocolModbus, release: r, blocked: n}
		}},
		{"Observer.OnResult parallel MaxConcurrency 1", true, func(c *EngineConfig, r chan struct{}, n *atomic.Int64) {
			c.Observer = blockedResults{p: ProtocolModbus, release: r, blocked: n}
		}},
		{"Logger line about the result", false, func(c *EngineConfig, r chan struct{}, _ *atomic.Int64) {
			c.Logger = matchLogger{match: "modbus: Modbus TCP: no match", act: func() { <-r }}
		}},
		{"OnProbe", false, func(c *EngineConfig, r chan struct{}, _ *atomic.Int64) {
			c.OnProbe = func(ProbeFact) { <-r }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				defer synctest.Wait()
				defer close(release)
				var blocked atomic.Int64
				a := &laneFP{info: modbusInfo, res: NoMatch(ProtocolModbus)}
				b := &laneFP{info: s7Info, res: Match(ProtocolS7, ConfidenceCertain, "matched")}
				cfg := DefaultEngineConfig()
				cfg.Parallel, cfg.MaxConcurrency = c.parallel, 1
				c.cfg(&cfg, release, &blocked)
				e := NewEngine(NewRegistry().MustRegister(a, b), cfg)
				target := loopback
				target.Timeout = 3 * time.Second // probe bound 30 s, observation bound 3 s
				ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				defer cancel()
				rep, ok := laneScan(e, ctx, target)
				if !ok {
					t.Fatal("Scan has not returned")
				}
				if n := b.calls.Load(); n != 1 || rep.Best.Protocol != ProtocolS7 {
					t.Errorf("second fingerprinter sent %d time(s), Report.Best = %v (%v): a blocked observer of the first probe changed the scan's outcome",
						n, rep.Best.Protocol, laneResult(rep, ProtocolS7).Error)
				}
			})
		})
	}
}

// Abandoned observations have a budget of their own (MaxAbandoned):
// while it is full, observations are dropped and counted and no probe is
// refused, so blocked OnResult calls and Logger lines stay within it
// (requirement 4, C6).
func TestAbandonedObservationsStayBounded(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  func(*EngineConfig, chan struct{}, *atomic.Int64)
	}{
		{"Observer.OnResult", func(c *EngineConfig, r chan struct{}, n *atomic.Int64) {
			c.Observer = blockedResults{release: r, blocked: n}
		}},
		{"Logger line about the result", func(c *EngineConfig, r chan struct{}, n *atomic.Int64) {
			c.Logger = matchLogger{match: "otfp: tcp://", act: func() { n.Add(1); defer n.Add(-1); <-r }}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const max, detects = 2, 8
				release := make(chan struct{})
				defer synctest.Wait()
				defer close(release)
				var blocked atomic.Int64
				a := &laneFP{info: modbusInfo, res: NoMatch(ProtocolModbus)}
				cfg := EngineConfig{MaxAbandoned: max}
				c.cfg(&cfg, release, &blocked)
				e := NewEngine(NewRegistry().MustRegister(a), cfg)
				target := loopback
				target.Timeout = 100 * time.Millisecond // probe bound 1 s
				for range detects {
					_, _ = e.Detect(context.Background(), target, ProtocolModbus)
				}
				// Past the bound of every delivery: the lane abandons the
				// blocked ones while the budget has room, then drops.
				time.Sleep(time.Second)
				synctest.Wait()
				st := e.Stats()
				if st.AbandonedObservations != max || st.DroppedObservations != detects-max {
					t.Errorf("stats %+v: want %d abandoned and %d dropped observations", st, max, detects-max)
				}
				if a.calls.Load() != detects || st.RefusedAtCapacity != 0 {
					t.Errorf("fingerprinter ran %d of %d times, stats %+v: a blocked observer refused probes", a.calls.Load(), detects, st)
				}
				if n := blocked.Load(); n > max || st.AbandonedObservations > max {
					t.Errorf("%d blocked observer calls running, stats %+v: abandoned observations exceed MaxAbandoned %d", n, st, max)
				}
			})
		})
	}
}
