// SPDX-License-Identifier: MIT

// Accounting and containment of the observation lane: cumulative totals
// of abandoned calls, a panic value whose Error panics, failing
// deliveries, and Flush from an observation.
// Deterministic: testing/synctest with gated callbacks, released before
// each bubble ends, or a child process for a crash.

package core_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	. "github.com/otfabric/go-otfp/core"
)

// totFP runs block (when set) and returns res and err.
type totFP struct {
	info  Info
	res   Result
	err   error
	block func(ctx context.Context, opts Options)
	calls atomic.Int64
}

func (f *totFP) Info() Info { return f.info }
func (f *totFP) Detect(ctx context.Context, _ Target, opts Options) (Result, error) {
	f.calls.Add(1)
	if f.block != nil {
		f.block(ctx, opts)
	}
	return f.res, f.err
}

type totResults struct{ on func(Result) }

func (totResults) OnStart(Protocol, Target) {}
func (o totResults) OnResult(r Result)      { o.on(r) }

// totField returns the EngineStats field of that name as a number, and
// whether there is one. By name, so that the test also runs against a
// release without the field.
func totField(st EngineStats, name string) (uint64, bool) {
	f := reflect.ValueOf(st).FieldByName(name)
	if !f.IsValid() {
		return 0, false
	}
	if f.CanUint() {
		return f.Uint(), true
	}
	return uint64(f.Int()), true //nolint:gosec // a count, never negative
}

// Every gauge of abandoned calls (Abandoned, AbandonedObservations) has a
// cumulative total beside it, so that a call abandoned and returned
// between two calls of Stats is still seen.
func TestAbandonedHasACumulativeTotal(t *testing.T) {
	for _, c := range []struct {
		name        string
		observation bool
		setup       func(release chan struct{}) (*Engine, *totFP)
	}{
		{"probe (fingerprinter)", false, func(release chan struct{}) (*Engine, *totFP) {
			fp := &totFP{info: modbusInfo, res: NoMatch(ProtocolModbus), block: func(context.Context, Options) { <-release }}
			return NewEngine(NewRegistry().MustRegister(fp), EngineConfig{}), fp
		}},
		{"observation (Observer.OnResult)", true, func(release chan struct{}) (*Engine, *totFP) {
			fp := &totFP{info: modbusInfo, res: NoMatch(ProtocolModbus)}
			return NewEngine(NewRegistry().MustRegister(fp), EngineConfig{
				Observer: totResults{on: func(Result) { <-release }}}), fp
		}},
		{"observation (OnProbe)", true, func(release chan struct{}) (*Engine, *totFP) {
			fp := &totFP{info: modbusInfo, res: NoMatch(ProtocolModbus)}
			var first atomic.Bool // not sync.Once: a goroutine blocked in Do is not durably blocked
			return NewEngine(NewRegistry().MustRegister(fp), EngineConfig{
				OnProbe: func(ProbeFact) {
					if first.CompareAndSwap(false, true) {
						<-release
					}
				}}), fp
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				e, _ := c.setup(release)
				target := loopback
				target.Timeout = 100 * time.Millisecond // probe bound 1 s
				_, _ = e.Detect(context.Background(), target, ProtocolModbus)
				time.Sleep(2 * time.Second) // past every bound
				synctest.Wait()
				during := e.Stats()
				close(release)
				synctest.Wait()
				after := e.Stats()
				if during.Abandoned != 1 {
					t.Fatalf("setup: stats while blocked %+v, want Abandoned 1", during)
				}
				var want uint64
				if c.observation {
					want = 1
				}
				total, ok := totField(after, "AbandonedTotal")
				obs, _ := totField(after, "AbandonedObservationsTotal")
				if !ok || total != 1 || obs != want || after.Abandoned != 0 {
					t.Errorf("the call abandoned has returned: stats while blocked %+v, after %+v; want AbandonedTotal 1 and AbandonedObservationsTotal %d", during, after, want)
				}
			})
		})
	}
}

// panicsInError is a panic value whose Error method panics.
type panicsInError struct{}

func (panicsInError) Error() string { panic("totals: Error of the panic value panics") }

// asPanics is a fingerprinter's error whose As method panics with
// panicsInError.
type asPanics struct{}

func (asPanics) Error() string { return "totals: application error" }
func (asPanics) As(any) bool   { panic(panicsInError{}) }
func (asPanics) Unwrap() error { return nil }

// Scan recovers a panic in a method of the probe's error (StopOnRefused:
// errors.As) and queues it for the Logger. The panic value is rendered on
// the observation lane, inside its containment: one whose Error panics in
// turn must not end the process, with or without a Logger.
func TestPanicValueOfAnErrorMethodIsContained(t *testing.T) {
	if os.Getenv("OTFP_TOTALS_CHILD") != "" {
		fp := &totFP{info: modbusInfo, res: NoMatch(ProtocolModbus), err: asPanics{}}
		cfg := DefaultEngineConfig() // StopOnRefused
		if os.Getenv("OTFP_TOTALS_CHILD") == "logger" {
			cfg.Logger = NopLogger()
		}
		e := NewEngine(NewRegistry().MustRegister(fp), cfg)
		target := loopback
		target.Timeout = time.Second
		_, _ = e.Scan(context.Background(), target)
		_ = e.Flush(context.Background())
		fmt.Printf("child survived: RecoveredPanics=%d\n", e.Stats().RecoveredPanics)
		return
	}
	for _, mode := range []string{"control: no Logger", "logger"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestPanicValueOfAnErrorMethodIsContained$", "-test.count=1")
			cmd.Env = append(os.Environ(), "OTFP_TOTALS_CHILD="+mode)
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "child survived: RecoveredPanics=1") {
				first := string(out)
				if i := strings.Index(first, "\ngoroutine "); i > 0 {
					first = first[:i]
				}
				if len(first) > 400 {
					first = first[:400]
				}
				t.Errorf("a panic in a method of the probe's error, whose value's Error panics, ended the process (%v):\n%s", err, first)
			}
		})
	}
}

// Each kind of observation that panics or calls runtime.Goexit is counted,
// and each lane delivers what follows in order.
func TestLaneSurvivesFailingDeliveries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		var seen []string
		rec := func(s string) { mu.Lock(); seen = append(seen, s); mu.Unlock() }
		fp := &totFP{info: modbusInfo, res: NoMatch(ProtocolModbus), block: func(_ context.Context, o Options) {
			o.Log().Debugf("fp-line")
		}}
		cfg := EngineConfig{
			OnProbe: func(f ProbeFact) {
				rec(fmt.Sprintf("fact-%d", f.Stage))
				if f.Stage == ProbeStarted {
					runtime.Goexit()
				}
				panic("totals fact")
			},
			Observer: totResults{on: func(Result) { rec("result"); runtime.Goexit() }},
		}
		cfg.Logger = totRecLogger{rec: rec}
		e := NewEngine(NewRegistry().MustRegister(fp), cfg)
		for range 3 {
			_, _ = e.Detect(context.Background(), loopback, ProtocolModbus)
		}
		if err := e.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		st := e.Stats()
		mu.Lock()
		defer mu.Unlock()
		// Each lane keeps its order; there is none between the two.
		var facts, others []string
		for _, s := range seen {
			if strings.HasPrefix(s, "fact-") {
				facts = append(facts, s)
			} else {
				others = append(others, s)
			}
		}
		for _, lane := range []struct{ got, want []string }{
			{facts, []string{fmt.Sprintf("fact-%d", ProbeStarted), fmt.Sprintf("fact-%d", ProbeFinished)}},
			{others, []string{"log:fp-line", "log:otfp:", "result"}},
		} {
			if len(lane.got) != 3*len(lane.want) {
				t.Fatalf("delivered %d observations, want %d: %v", len(lane.got), 3*len(lane.want), lane.got)
			}
			for i, s := range lane.got {
				if !strings.HasPrefix(s, lane.want[i%len(lane.want)]) {
					t.Errorf("observation %d = %q, want prefix %q (order)", i, s, lane.want[i%len(lane.want)])
				}
			}
		}
		// Per Detect: Started Goexit, Finished panic, OnResult Goexit, two Logger lines panic.
		if st.FailedObservations != 3*5 || st.AbandonedObservations != 0 || st.DroppedObservations+st.DroppedFacts != 0 {
			t.Errorf("stats %+v, want FailedObservations 15 and nothing abandoned or dropped", st)
		}
	})
}

type totRecLogger struct{ rec func(string) }

func (l totRecLogger) Debugf(f string, a ...any) {
	l.rec("log:" + fmt.Sprintf(f, a...))
	panic("totals logger")
}
func (totRecLogger) Infof(string, ...any)  {}
func (totRecLogger) Warnf(string, ...any)  {}
func (totRecLogger) Errorf(string, ...any) {}

// Flush called from an observation waits for its own delivery only up to
// that delivery's bound (the lane then abandons and counts it): the
// bounded, counted fallback of the self-recognition ruling.
func TestFlushFromAnObservationIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var e *Engine
		var took atomic.Int64
		var first atomic.Bool
		fp := &totFP{info: modbusInfo, res: NoMatch(ProtocolModbus)}
		e = NewEngine(NewRegistry().MustRegister(fp), EngineConfig{OnProbe: func(ProbeFact) {
			if first.CompareAndSwap(false, true) {
				start := time.Now()
				_ = e.Flush(context.Background())
				took.Store(int64(time.Since(start)))
			}
		}})
		target := loopback
		target.Timeout = 3 * time.Second
		_, _ = e.Detect(context.Background(), target, ProtocolModbus)
		ch := make(chan error, 1)
		go func() { ch <- e.Flush(context.Background()) }()
		select {
		case <-ch:
		case <-time.After(time.Hour):
			t.Fatal("Flush has not returned after an hour")
		}
		synctest.Wait()
		if d := time.Duration(took.Load()); d != 3*time.Second {
			t.Errorf("Flush from OnProbe returned after %v, want the delivery's bound 3s", d)
		}
	})
}
