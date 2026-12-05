// SPDX-License-Identifier: MIT

package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

// exitObserver calls runtime.Goexit in OnStart or OnResult of one protocol.
type exitObserver struct {
	start, result Protocol
}

func (o exitObserver) OnStart(p Protocol, _ Target) {
	if p == o.start {
		runtime.Goexit()
	}
}

func (o exitObserver) OnResult(r Result) {
	if r.Protocol == o.result {
		runtime.Goexit()
	}
}

type exitLogger struct{ Logger }

func (exitLogger) Debugf(string, ...any) { runtime.Goexit() }

type exitFP struct{ info Info }

func (f exitFP) Info() Info { return f.info }
func (f exitFP) Detect(context.Context, Target, Options) (Result, error) {
	runtime.Goexit()
	return Result{}, nil
}

// A callback or a fingerprinter that calls runtime.Goexit ends the probe's
// goroutine only: Scan returns, every probe has a result, and the facts end
// with Finished. A fingerprinter or OnStart that exited ends its probe, and
// its result says so; an observer (OnResult, the Logger) that exited
// changes no result and is counted.
func TestGoexitEndsOneProbeOnly(t *testing.T) {
	type tc struct {
		cfg      func(*EngineConfig)
		fps      func() []Fingerprinter
		exited   Protocol
		op, name string
		observed bool // only an observer exited: no result changes
	}
	cases := map[string]tc{
		"OnStart":  {cfg: func(c *EngineConfig) { c.Observer = exitObserver{start: ProtocolS7} }, exited: ProtocolS7, op: "observer", name: "Observer.OnStart"},
		"OnResult": {cfg: func(c *EngineConfig) { c.Observer = exitObserver{result: ProtocolS7} }, observed: true},
		"Logger":   {cfg: func(c *EngineConfig) { c.Logger = exitLogger{NopLogger()} }, observed: true},
		"fingerprinter": {fps: func() []Fingerprinter {
			return append(wireFPs()[:2:2], exitFP{info: Info{Protocol: ProtocolMMS, Network: TCP, Priority: 3}})
		}, exited: ProtocolMMS, op: "detect", name: "the fingerprinter"},
	}
	for name, c := range cases {
		for _, parallel := range []bool{false, true} {
			for _, withFacts := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/parallel=%v/facts=%v", name, parallel, withFacts), func(t *testing.T) {
					l := listenCounting(t)
					cfg := EngineConfig{Parallel: parallel}
					fs := &facts{}
					if withFacts {
						cfg.OnProbe = fs.on
					}
					if c.cfg != nil {
						c.cfg(&cfg)
					}
					fps := wireFPs()
					if c.fps != nil {
						fps = c.fps()
					}
					e := NewEngine(NewRegistry().MustRegister(fps...), cfg)
					done := make(chan Report, 1)
					go func() {
						rep, _ := e.Scan(context.Background(), l.target())
						done <- rep
					}()
					var rep Report
					select {
					case rep = <-done:
					case <-time.After(10 * time.Second):
						t.Fatal("Scan did not return")
					}
					flush(t, e)
					if len(rep.Results) != 3 {
						t.Fatalf("%d results: %v", len(rep.Results), rep.Results)
					}
					if want := map[bool]uint64{true: 1}[c.observed]; c.cfg != nil && c.observed {
						if name == "Logger" {
							want = 3 // the engine's line about each result
						}
						if got := e.Stats().FailedObservations; got != want {
							t.Errorf("FailedObservations = %d, want %d", got, want)
						}
					}
					for _, r := range rep.Results {
						if c.observed {
							if !r.Matched || r.Error != nil {
								t.Errorf("%s: %v (%v); an observer that exited changed the result", r.Protocol, r, r.Error)
							}
							continue
						}
						exited := r.Protocol == c.exited
						var de *DetectError
						isExit := errors.As(r.Error, &de) && de.Op == c.op && errors.Is(r.Error, ErrCallbackExited) &&
							strings.Contains(r.Error.Error(), c.name)
						if exited != isExit || r.DetectionID == "" || r.Timestamp.IsZero() || (exited && r.Matched) {
							t.Errorf("%s: %v (%v); exited %v", r.Protocol, r, r.Error, exited)
						}
					}
					if withFacts && len(fs.of(ProbeFinished)) != 3 {
						t.Errorf("finished facts: %+v", fs.got)
					}
				})
			}
		}
	}
}

// The facts of a scan: what was left out and why, what ran, and in a
// parallel scan what an early stop withdrew.
func TestProbeFactsOfAScan(t *testing.T) {
	l := listenCounting(t)
	sel := &wireFP{info: Info{Protocol: ProtocolDNP3, Network: TCP, Priority: 9}}
	ro := &wireFP{info: Info{Protocol: ProtocolSunSpec, Network: TCP, Priority: 8, Intrusiveness: ReadOnly}}
	likely := &fakeFP{info: Info{Protocol: ProtocolModbus, Network: TCP, Priority: 1, Ports: []int{l.target().Port}}, result: mod(ProtocolModbus, ConfidenceCertain)}
	other := &fakeFP{info: Info{Protocol: ProtocolS7, Network: TCP, Priority: 2}, result: mod(ProtocolS7, ConfidenceCertain)}
	fs := &facts{}
	e := NewEngine(NewRegistry().MustRegister(sel, ro, likely, other), EngineConfig{
		Exclude: []Protocol{ProtocolDNP3}, LikelyOnly: true, OnProbe: fs.on,
	})
	if _, err := e.Scan(context.Background(), l.target()); err != nil {
		t.Fatal(err)
	}
	flush(t, e)
	skips := map[Protocol]SkipReason{}
	for _, f := range fs.of(ProbeSkipped) {
		skips[f.Protocol] = f.Skip
		if f.DetectionID != "" || f.Scan == "" {
			t.Errorf("skipped %+v", f)
		}
	}
	want := map[Protocol]SkipReason{ProtocolDNP3: SkipNotSelected, ProtocolSunSpec: SkipIntrusiveness, ProtocolS7: SkipNotLikely}
	if fmt.Sprint(skips) != fmt.Sprint(want) {
		t.Errorf("skips %v, want %v", skips, want)
	}

	// Early stop, sequential and parallel; a port that refuses.
	fs = &facts{}
	e = NewEngine(NewRegistry().MustRegister(likely, other), EngineConfig{EarlyStop: true, OnProbe: fs.on})
	_, _ = e.Scan(context.Background(), l.target())
	flush(t, e)
	if s := fs.of(ProbeSkipped); len(s) != 1 || s[0].Skip != SkipEarlyStop || s[0].Protocol != ProtocolS7 {
		t.Errorf("early stop: %+v", fs.got)
	}

	fs = &facts{}
	slow := &fakeFP{info: Info{Protocol: ProtocolMMS, Network: TCP, Priority: 2}, delay: 5 * time.Second}
	fast := &fakeFP{info: Info{Protocol: ProtocolModbus, Network: TCP, Priority: 1}, result: mod(ProtocolModbus, ConfidenceCertain), delay: 50 * time.Millisecond}
	late := &fakeFP{info: Info{Protocol: ProtocolS7, Network: TCP, Priority: 3}, result: mod(ProtocolS7, ConfidenceCertain)}
	e = NewEngine(NewRegistry().MustRegister(fast, slow, late), EngineConfig{EarlyStop: true, Parallel: true, MaxConcurrency: 2, OnProbe: fs.on})
	rep, _ := e.Scan(context.Background(), l.target())
	flush(t, e)
	if w := fs.of(ProbeWithdrawn); len(w) != 1 || w[0].Protocol != ProtocolMMS || w[0].DetectionID == "" || len(rep.Results) != 1 {
		t.Errorf("withdrawn: %+v; results %v", fs.got, rep.Results)
	}
	if s := fs.of(ProbeSkipped); len(s) != 1 || s[0].Protocol != ProtocolS7 || s[0].Skip != SkipEarlyStop {
		t.Errorf("parallel skip after the stop: %+v", s)
	}

	fs = &facts{}
	closed := closedPort(t)
	e = NewEngine(NewRegistry().MustRegister(wireFPs()...), EngineConfig{StopOnRefused: true, OnProbe: fs.on})
	_, _ = e.Scan(context.Background(), closed)
	flush(t, e)
	if s := fs.of(ProbeSkipped); len(s) != 2 || s[0].Skip != SkipPortRefused {
		t.Errorf("port refused: %+v", fs.got)
	}
}

// closedPort is a loopback port nothing listens on.
func closedPort(t *testing.T) Target {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return Target{Host: "127.0.0.1", Port: port, Timeout: time.Second}
}

// A scan whose context ends reports the probes it did not start.
func TestProbeFactsOfACancelledScan(t *testing.T) {
	for _, parallel := range []bool{false, true} {
		for _, sem := range []int{0, 1} {
			fs := &facts{}
			ctx, cancel := context.WithCancel(context.Background())
			first := &fakeFP{info: Info{Protocol: ProtocolModbus, Network: TCP, Priority: 1}, result: mod(ProtocolModbus, ConfidenceLow)}
			e := NewEngine(NewRegistry().MustRegister(first, &fakeFP{info: Info{Protocol: ProtocolS7, Network: TCP, Priority: 2}}),
				EngineConfig{Parallel: parallel, MaxConcurrency: sem, MinInterval: time.Hour, OnProbe: func(f ProbeFact) {
					fs.on(f)
					if f.Stage == ProbeFinished {
						cancel()
					}
				}})
			_, _ = e.Scan(ctx, loopback)
			flush(t, e) // facts are delivered on the engine's lane, after Scan returned
			if s := fs.of(ProbeSkipped); len(s) != 1 || s[0].Skip != SkipCancelled || s[0].Protocol != ProtocolS7 {
				t.Errorf("parallel=%v sem=%d: %+v", parallel, sem, fs.got)
			}
			cancel()
		}
	}
	// A full semaphore when the context ends.
	fs := &facts{}
	ctx, cancel := context.WithCancel(context.Background())
	block := &fakeFP{info: Info{Protocol: ProtocolModbus, Network: TCP, Priority: 1}, delay: time.Hour}
	e := NewEngine(NewRegistry().MustRegister(block, &fakeFP{info: Info{Protocol: ProtocolS7, Network: TCP, Priority: 2}}),
		EngineConfig{Parallel: true, MaxConcurrency: 1, OnProbe: func(f ProbeFact) {
			fs.on(f)
			if f.Stage == ProbeStarted {
				go func() { time.Sleep(20 * time.Millisecond); cancel() }()
			}
		}})
	_, _ = e.Scan(ctx, loopback)
	waitAbandoned(t, e)
	flush(t, e)
	if s := fs.of(ProbeSkipped); len(s) != 1 || s[0].Skip != SkipCancelled {
		t.Errorf("semaphore: %+v", fs.got)
	}
}

// An observation cannot change an outcome: a panic or runtime.Goexit in
// OnProbe leaves every result as it is without OnProbe.
func TestOnProbeCannotChangeAnOutcome(t *testing.T) {
	l := listenCounting(t)
	for name, on := range map[string]func(ProbeFact){
		"panic":  func(ProbeFact) { panic("observation") },
		"goexit": func(ProbeFact) { runtime.Goexit() },
		"mutate": func(f ProbeFact) { f.Matched, f.Err = false, errors.New("x") },
	} {
		e := NewEngine(NewRegistry().MustRegister(wireFPs()...), EngineConfig{OnProbe: on, Authorize: func(context.Context, Probe) error { return nil }})
		rep, err := e.Scan(context.Background(), l.target())
		if err != nil || len(rep.Results) != 3 {
			t.Fatalf("%s: %v", name, err)
		}
		for _, r := range rep.Results {
			if !r.Matched || r.Error != nil {
				t.Errorf("%s: %v", name, r)
			}
		}
	}
}

// What the meter counts, and the anomalies a fingerprinter notes.
func TestProbeCountsAndNote(t *testing.T) {
	var none Options
	none.Note(AnomalyDiscarded) // no meter: nothing
	m := &meter{}
	o := Options{meter: m}
	for _, a := range []Anomaly{AnomalyDiscarded, AnomalyStrayLimit, AnomalyReadLimit, AnomalyTraceLimit, AnomalyTraceLimit, Anomaly(99)} {
		o.Note(a)
	}
	l := listenCounting(t)
	c, err := o.Dial(context.Background(), "tcp", l.target().Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 16)
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	n, _ := c.Read(b)
	_ = c.Close()
	_, _ = c.Write([]byte("x")) // after close: nothing counted
	_, _ = c.Read(b)
	want := ProbeCounts{Connections: 1, Written: 4, Read: uint64(n), Discarded: 1, StrayLimit: 1, ReadLimit: 1, TraceLimit: 2}
	if got := m.counts(); got != want || n != 4 {
		t.Errorf("counts %+v, want %+v", got, want)
	}
}

func TestStageAndReasonStrings(t *testing.T) {
	got := []string{}
	for s := ProbeStage(0); s <= ProbeWithdrawn; s++ {
		got = append(got, s.String())
	}
	for r := SkipReason(0); r <= SkipCancelled; r++ {
		got = append(got, r.String())
	}
	want := "unknown skipped refused started finished withdrawn none not selected intrusiveness not likely early stop port refused cancelled"
	if strings.Join(got, " ") != want {
		t.Errorf("%q", strings.Join(got, " "))
	}
	if err := (callbackError{name: "x", v: 1}).Unwrap(); err != nil {
		t.Errorf("Unwrap of a non-error: %v", err)
	}
}

// stubFP decides without I/O.
type stubFP struct{}

func (stubFP) Info() Info { return Info{Protocol: ProtocolModbus, Network: TCP, Ports: []int{502}} }
func (stubFP) Detect(context.Context, Target, Options) (Result, error) {
	return Result{Protocol: ProtocolModbus, Matched: true, Confidence: 1, DetectionID: "x"}, nil
}

// The allocation budget of the engine's own path, with no decision point
// and no observation set, measured with go1.27.4 and go1.26.11
// darwin/arm64: 8 for Detect and 14 for a Scan of one probe, with and
// without the race detector. v0.10.0 made 2 and 10 (11); v0.11.0 to
// v0.13.1 made 4 and 12 (13): the two more are the probe's goroutine, which
// makes runtime.Goexit in a fingerprinter or callback end that probe only.
// Since v0.14.0 the probe's context carries its bound (ProbeTimeout) and
// the probe's job a channel: four more for Detect, two for Scan. Authorize
// and OnProbe unset add nothing.
func TestUnsetPathAllocationBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("allocation budget")
	}
	e := NewEngine(NewRegistry().MustRegister(stubFP{}), DefaultEngineConfig())
	tg := Target{Host: "127.0.0.1", Port: 502}
	ctx := context.Background()
	if n := testing.AllocsPerRun(200, func() { _, _ = e.Detect(ctx, tg, ProtocolModbus) }); n > 8 {
		t.Errorf("Detect: %v allocations, budget 8", n)
	}
	if n := testing.AllocsPerRun(200, func() { _, _ = e.Scan(ctx, tg) }); n > 14 {
		t.Errorf("Scan: %v allocations, budget 14", n)
	}
}

// waitAbandoned waits until no abandoned call of e is running: facts that
// follow the end of a scan's context are not waited for by Scan.
func waitAbandoned(t *testing.T, e *Engine) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for e.Stats().Abandoned != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d abandoned calls still running", e.Stats().Abandoned)
		}
		time.Sleep(time.Millisecond) // polling a condition with a deadline
	}
}
