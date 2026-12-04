// SPDX-License-Identifier: MIT

package core_test

import (
	"context"
	"errors"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	. "github.com/otfabric/go-otfp/core"
)

// A scan inspects each probe's error (StopOnRefused), whose methods may be
// the application's, inside the probe's job: the scan waits for them only
// until its context ends, counts what it abandons, and keeps the result of
// a probe whose error method panics or ends its goroutine (rows C1, C10,
// C11). The tests run in a testing/synctest bubble: the deadline expires
// on the bubble's clock, and every goroutine must have ended when a test
// ends.

// scanModes are the two ways a scan runs its probes.
var scanModes = []struct {
	name     string
	parallel bool
}{{"sequential", false}, {"parallel", true}}

// C1, C11. A method of a probe's error that blocks holds the scan only
// until its context ends: Scan returns at the deadline with the probe's
// settled result, and the probe counts as abandoned until the method
// returns.
func TestC01BlockingErrorMethodEndsAtTheContext(t *testing.T) {
	for _, mode := range scanModes {
		t.Run(mode.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				defer close(release)
				a := errFP{info: modbusInfo, as: func() { <-release }}
				e := NewEngine(NewRegistry().MustRegister(a), EngineConfig{Parallel: mode.parallel, StopOnRefused: true})
				const deadline = time.Second
				ctx, cancel := context.WithTimeout(context.Background(), deadline)
				defer cancel()
				start := time.Now()
				var took time.Duration
				done := make(chan Report, 1)
				go func() {
					rep, _ := e.Scan(ctx, loopback)
					took = time.Since(start)
					done <- rep
				}()
				time.Sleep(2 * deadline)
				var rep Report
				select {
				case rep = <-done:
				default:
					t.Fatalf("Scan has not returned %v after it began, with its context ended after %v", 2*deadline, deadline)
				}
				if took != deadline {
					t.Errorf("Scan returned after %v, want %v", took, deadline)
				}
				// The probe had settled its result before the method ran:
				// that result stands, and the abandoned method is counted.
				var ae asErr
				if len(rep.Results) != 1 || !errors.As(rep.Results[0].Error, &ae) {
					t.Errorf("results %+v, want the probe's own", rep.Results)
				}
				if n := e.Stats().Abandoned; n != 1 {
					t.Errorf("Stats().Abandoned = %d, want 1 while the method blocks", n)
				}
				release <- struct{}{}
				synctest.Wait()
				if n := e.Stats().Abandoned; n != 0 {
					t.Errorf("Stats().Abandoned = %d once the method returned, want 0", n)
				}
			})
		})
	}
}

// C10. A method of a probe's error that ends its goroutine
// (runtime.Goexit), or panics, while the scan inspects it: the probe's
// result is kept, it does not stop the scan, the other probe's result is
// there, and the failure is counted.
func TestC10GoexitInErrorMethod(t *testing.T) {
	for _, mode := range scanModes {
		for _, fail := range []struct {
			name string
			do   func()
		}{{"Goexit", runtime.Goexit}, {"panic", func() { panic("error method failed") }}} {
			t.Run(mode.name+"/"+fail.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var calls atomic.Int32
					a := errFP{info: modbusInfo, as: func() { calls.Add(1); fail.do() }}
					b := errFP{info: s7Info, as: func() {}}
					e := NewEngine(NewRegistry().MustRegister(a, b), EngineConfig{Parallel: mode.parallel, StopOnRefused: true})
					done := make(chan Report, 1)
					go func() {
						rep, _ := e.Scan(context.Background(), loopback)
						done <- rep
					}()
					synctest.Wait()
					var rep Report
					select {
					case rep = <-done:
					default:
						t.Fatal("Scan has not returned")
					}
					got := map[Protocol]Result{}
					for _, r := range rep.Results {
						got[r.Protocol] = r
					}
					var ae asErr
					if len(rep.Results) != 2 || !errors.As(got[ProtocolS7].Error, &ae) {
						t.Errorf("results %+v, want both probes'", rep.Results)
					}
					if r, ok := got[ProtocolModbus]; !ok || r.Error == nil {
						t.Errorf("the result of the probe whose error method failed: %+v, want it kept", r)
					}
					st := e.Stats()
					exits, panics := st.ExitedErrorMethods, st.RecoveredPanics
					if fail.name == "Goexit" && (exits != 1 || panics != 0) {
						t.Errorf("ExitedErrorMethods %d, RecoveredPanics %d; want 1 and 0", exits, panics)
					}
					if fail.name == "panic" && (exits != 0 || panics != 1) {
						t.Errorf("ExitedErrorMethods %d, RecoveredPanics %d; want 0 and 1", exits, panics)
					}
					if st.Abandoned != 0 {
						t.Errorf("Stats().Abandoned = %d, want 0", st.Abandoned)
					}
				})
			})
		}
	}
}

// Detect names its protocol and is not a scan: it does not inspect the
// probe's error.
func TestDetectDoesNotInspectTheError(t *testing.T) {
	var calls atomic.Int32
	a := errFP{info: modbusInfo, as: func() { calls.Add(1) }}
	e := NewEngine(NewRegistry().MustRegister(a), EngineConfig{StopOnRefused: true})
	r, err := e.Detect(context.Background(), loopback, ProtocolModbus)
	if err != nil || r.Error == nil {
		t.Fatalf("Detect = %+v, %v", r, err)
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("the error's As was called %d times by Detect, want 0", n)
	}
}

// A sequential scan that has stopped does not inspect the errors of the
// refinements it still runs.
func TestAStoppedSequentialScanDoesNotInspectFurtherErrors(t *testing.T) {
	var calls atomic.Int32
	matched := matchFP{info: modbusInfo}
	refinement := errFP{info: Info{Protocol: ProtocolSunSpec, Network: TCP, Priority: 2, Refines: ProtocolModbus}, as: func() { calls.Add(1) }}
	e := NewEngine(NewRegistry().MustRegister(matched, refinement), EngineConfig{EarlyStop: true, HighConfidenceThreshold: 0.5, StopOnRefused: true})
	rep, err := e.Scan(context.Background(), loopback)
	if err != nil || len(rep.Results) != 2 {
		t.Fatalf("Scan = %+v, %v; want both results", rep.Results, err)
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("the refinement's error was inspected %d times after the stop, want 0", n)
	}
}

// matchFP matches with full confidence.
type matchFP struct{ info Info }

func (f matchFP) Info() Info { return f.info }
func (f matchFP) Detect(context.Context, Target, Options) (Result, error) {
	return Result{Protocol: f.info.Protocol, Matched: true, Confidence: 1}, nil
}
