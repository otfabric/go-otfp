// SPDX-License-Identifier: MIT

package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// countingListener is a loopback TCP listener that counts the connections
// it accepts and the octets they carry.
type countingListener struct {
	ln            net.Listener
	conns, octets atomic.Int64
	wg            sync.WaitGroup
}

func listenCounting(t *testing.T) *countingListener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &countingListener{ln: ln}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		for {
			cn, err := ln.Accept()
			if err != nil {
				return
			}
			c.conns.Add(1)
			c.wg.Add(1)
			go func() {
				defer c.wg.Done()
				defer cn.Close() //nolint:errcheck
				b := make([]byte, 512)
				for {
					n, err := cn.Read(b)
					c.octets.Add(int64(n))
					if err != nil {
						return
					}
					_, _ = cn.Write([]byte("pong"))
				}
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); c.wg.Wait() })
	return c
}

func (c *countingListener) target() Target {
	return Target{Host: "127.0.0.1", Port: c.ln.Addr().(*net.TCPAddr).Port, Timeout: 2 * time.Second}
}

// settled waits until the listener has no connection left to read.
func (c *countingListener) seen() (int64, int64) {
	time.Sleep(20 * time.Millisecond)
	return c.conns.Load(), c.octets.Load()
}

// wireFP dials through Options.Dial, writes "ping" and reads the answer.
type wireFP struct {
	info  Info
	calls atomic.Int64
}

func (f *wireFP) Info() Info { return f.info }
func (f *wireFP) Detect(ctx context.Context, t Target, o Options) (Result, error) {
	f.calls.Add(1)
	c, err := o.Dial(ctx, "tcp", t.Addr(), t.EffectiveTimeout())
	if err != nil {
		return NoMatch(f.info.Protocol), ClassifyDial(f.info.Protocol, t.Addr(), err)
	}
	defer c.Close() //nolint:errcheck
	_ = c.SetDeadline(time.Now().Add(t.EffectiveTimeout()))
	if _, err := c.Write([]byte("ping")); err != nil {
		return NoMatch(f.info.Protocol), ClassifyIO(f.info.Protocol, t.Addr(), "write", err)
	}
	b := make([]byte, 4)
	if _, err := c.Read(b); err != nil {
		return NoMatch(f.info.Protocol), ClassifyIO(f.info.Protocol, t.Addr(), "read", err)
	}
	return Match(f.info.Protocol, ConfidenceMedium, string(b)), nil
}

func wireFPs() []Fingerprinter {
	return []Fingerprinter{
		&wireFP{info: Info{Protocol: ProtocolModbus, Network: TCP, Priority: 1}},
		&wireFP{info: Info{Protocol: ProtocolS7, Network: TCP, Priority: 2}},
		&wireFP{info: Info{Protocol: ProtocolMMS, Network: TCP, Priority: 3}},
	}
}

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

// Every way a decision can fail refuses, in sequential and in parallel
// scans: nothing reaches the listener, the scan goes on, and each result
// records the refusal and why.
func TestAuthorizeFailureNeverGrants(t *testing.T) {
	cases := map[string]struct {
		authorize Authorizer
		cause     error  // errors.Is of the result's error
		text      string // in the result's error
	}{
		"error":  {func(context.Context, Probe) error { return errors.New("not in scope") }, ErrRefused, "not in scope"},
		"panic":  {func(context.Context, Probe) error { panic("bug") }, ErrRefused, "Authorize did not return normally: bug"},
		"goexit": {func(context.Context, Probe) error { runtime.Goexit(); return nil }, ErrCallbackExited, "it called runtime.Goexit"},
	}
	for name, tc := range cases {
		for _, parallel := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/parallel=%v", name, parallel), func(t *testing.T) {
				l := listenCounting(t)
				fs := &facts{}
				fps := wireFPs()
				e := NewEngine(NewRegistry().MustRegister(fps...), EngineConfig{Parallel: parallel, Authorize: tc.authorize, OnProbe: fs.on})
				rep, err := e.Scan(context.Background(), l.target())
				if err != nil || len(rep.Results) != 3 {
					t.Fatalf("Scan: %v, %d results", err, len(rep.Results))
				}
				for _, r := range rep.Results {
					var re *RefusedError
					if r.Matched || !errors.As(r.Error, &re) || re.By != RefusedByAuthorize || !errors.Is(r.Error, tc.cause) ||
						!strings.Contains(r.Error.Error(), tc.text) || r.DetectionID == "" {
						t.Errorf("%v (%v); want a refusal by authorize matching %v with %q", r, r.Error, tc.cause, tc.text)
					}
				}
				for _, fp := range fps {
					if n := fp.(*wireFP).calls.Load(); n != 0 {
						t.Errorf("%s called %d times", fp.Info().Protocol, n)
					}
				}
				if conns, octets := l.seen(); conns != 0 || octets != 0 {
					t.Errorf("listener saw %d connections and %d octets; want none", conns, octets)
				}
				if n := len(fs.of(ProbeRefused)); n != 3 || len(fs.of(ProbeStarted)) != 0 || len(fs.of(ProbeFinished)) != 0 {
					t.Errorf("facts %v; want 3 refused, nothing started or finished", fs.got)
				}
			})
		}
	}
}

// A decision that allows after the probe's context ended refuses, and one
// that has not returned when it ends refuses without being waited for.
func TestAuthorizeLateAllowRefuses(t *testing.T) {
	l := listenCounting(t)
	fp := &wireFP{info: Info{Protocol: ProtocolModbus, Network: TCP}}
	reg := NewRegistry().MustRegister(fp)

	ctx, cancel := context.WithCancel(context.Background())
	e := NewEngine(reg, EngineConfig{Authorize: func(context.Context, Probe) error { cancel(); return nil }})
	r, _ := e.Detect(ctx, l.target(), ProtocolModbus)
	if !errors.Is(r.Error, ErrLateDecision) || !errors.Is(r.Error, context.Canceled) || !errors.Is(r.Error, ErrRefused) {
		t.Errorf("allow after cancel: %v", r.Error)
	}

	release := make(chan struct{})
	defer close(release)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	e = NewEngine(reg, EngineConfig{Authorize: func(context.Context, Probe) error { <-release; return nil }})
	start := time.Now()
	r, _ = e.Detect(ctx2, l.target(), ProtocolModbus)
	if !errors.Is(r.Error, ErrLateDecision) || !errors.Is(r.Error, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Errorf("pending decision at the deadline: %v after %v", r.Error, time.Since(start))
	}

	// A context that ended before the probe: the decision is not asked.
	asked := false
	e = NewEngine(reg, EngineConfig{Authorize: func(context.Context, Probe) error { asked = true; return nil }})
	ctx3, cancel3 := context.WithCancel(context.Background())
	cancel3()
	r, _ = e.Detect(ctx3, l.target(), ProtocolModbus)
	if asked || !errors.Is(r.Error, ErrLateDecision) {
		t.Errorf("ended context: asked %v, %v", asked, r.Error)
	}
	if fp.calls.Load() != 0 {
		t.Errorf("fingerprinter called %d times", fp.calls.Load())
	}
	if conns, octets := l.seen(); conns != 0 || octets != 0 {
		t.Errorf("listener saw %d connections and %d octets", conns, octets)
	}
}

// The decision sees what will run, keyed as the result and facts are, and
// an allowed probe runs.
func TestAuthorizeSeesTheProbe(t *testing.T) {
	l := listenCounting(t)
	var mu sync.Mutex
	var seen []Probe
	fs := &facts{}
	fps := wireFPs()
	e := NewEngine(NewRegistry().MustRegister(fps...), EngineConfig{
		Mode: ModeIdentify, MaxIntrusiveness: ReadOnly, OnProbe: fs.on,
		Authorize: func(_ context.Context, p Probe) error {
			mu.Lock()
			seen = append(seen, p)
			mu.Unlock()
			if p.Protocol == ProtocolS7 {
				return fmt.Errorf("%w: no S7 here", ErrRefused)
			}
			return nil
		},
	})
	rep, err := e.Scan(context.Background(), l.target())
	if err != nil || len(seen) != 3 {
		t.Fatalf("Scan: %v; decisions %v", err, seen)
	}
	for _, p := range seen {
		r := resultOf(t, rep, p.Protocol)
		if p.Scan == "" || p.DetectionID != r.DetectionID || p.Mode != ModeIdentify || p.MaxIntrusiveness != ReadOnly || p.Target != l.target() {
			t.Errorf("probe %+v, result %s", p, r.DetectionID)
		}
		if p.Scan != seen[0].Scan {
			t.Errorf("one scan, two identifiers: %s %s", p.Scan, seen[0].Scan)
		}
	}
	if r := resultOf(t, rep, ProtocolS7); !errors.Is(r.Error, ErrRefused) || !strings.Contains(r.Error.Error(), "s7comm 127.0.0.1") {
		t.Errorf("S7: %v", r.Error)
	}
	if r := resultOf(t, rep, ProtocolModbus); !r.Matched {
		t.Errorf("Modbus: %v", r)
	}
	if conns, _ := l.seen(); conns != 2 {
		t.Errorf("%d connections; want 2", conns)
	}
	fin := fs.of(ProbeFinished)
	if len(fin) != 2 || len(fs.of(ProbeStarted)) != 2 || len(fs.of(ProbeRefused)) != 1 {
		t.Fatalf("facts %+v", fs.got)
	}
	for _, f := range fin {
		if f.Counts.Connections != 1 || f.Counts.Written != 4 || f.Counts.Read != 4 || !f.Matched || f.Duration <= 0 || f.Scan != seen[0].Scan {
			t.Errorf("finished %+v", f)
		}
	}
}

// Engine.Detect applies MaxIntrusiveness: a fingerprinter above it is not
// called, and its result is a refusal.
func TestDetectHonoursMaxIntrusiveness(t *testing.T) {
	l := listenCounting(t)
	fp := &wireFP{info: Info{Protocol: ProtocolSunSpec, Network: TCP, Intrusiveness: ReadOnly}}
	fs := &facts{}
	obs := &failingObserver{}
	e := NewEngine(NewRegistry().MustRegister(fp), EngineConfig{MaxIntrusiveness: Passive, OnProbe: fs.on, Observer: obs})
	r, err := e.Detect(context.Background(), l.target(), ProtocolSunSpec)
	flush(t, e)
	var re *RefusedError
	if err != nil || !errors.As(r.Error, &re) || re.By != RefusedByIntrusiveness || !errors.Is(re.Err, errIntrusiveness) {
		t.Fatalf("Detect: %v, %v", err, r.Error)
	}
	if fp.calls.Load() != 0 || len(obs.started) != 0 || len(obs.done) != 1 || len(fs.of(ProbeRefused)) != 1 {
		t.Errorf("calls %d, observer %v %v, facts %v", fp.calls.Load(), obs.started, obs.done, fs.got)
	}
	if conns, octets := l.seen(); conns != 0 || octets != 0 {
		t.Errorf("listener saw %d connections and %d octets", conns, octets)
	}
	e = NewEngine(NewRegistry().MustRegister(fp), EngineConfig{MaxIntrusiveness: ReadOnly})
	if r, _ := e.Detect(context.Background(), l.target(), ProtocolSunSpec); !r.Matched {
		t.Errorf("ReadOnly allowed: %v", r)
	}
}

// Plan is a dry run: the probes a scan considers, in order, with nothing
// sent.
func TestPlanSendsNothing(t *testing.T) {
	l := listenCounting(t)
	fps := wireFPs()
	ro := &wireFP{info: Info{Protocol: ProtocolSunSpec, Network: TCP, Intrusiveness: ReadOnly, Description: "reads"}}
	e := NewEngine(NewRegistry().MustRegister(append(fps, ro)...), EngineConfig{Exclude: []Protocol{ProtocolS7}, Mode: ModeIdentify})
	plan, err := e.Plan(l.target())
	if err != nil || len(plan) != 2 || plan[0].Protocol != ProtocolModbus || plan[1].Protocol != ProtocolMMS {
		t.Fatalf("Plan: %v %+v", err, plan)
	}
	if plan[0].Scan != "" || plan[0].DetectionID != "" || plan[0].Mode != ModeIdentify {
		t.Errorf("planned probe %+v", plan[0])
	}
	if conns, _ := l.seen(); conns != 0 {
		t.Errorf("Plan connected %d times", conns)
	}
	if _, err := e.Plan(Target{}); err == nil {
		t.Error("Plan of an invalid target")
	}
	var nilEngine *Engine
	if _, err := nilEngine.Plan(l.target()); !errors.Is(err, ErrNoFingerprinters) {
		t.Errorf("nil engine: %v", err)
	}
	udp := l.target()
	udp.Network = UDP
	if _, err := e.Plan(udp); !errors.Is(err, ErrNoFingerprinters) {
		t.Errorf("no UDP fingerprinter: %v", err)
	}
}

// A Dialer refuses with ErrRefused: the result is a refusal, not a
// connection error, and nothing is sent.
func TestDialerRefusal(t *testing.T) {
	l := listenCounting(t)
	refuse := func(_ context.Context, _, addr string) (net.Conn, error) {
		return nil, fmt.Errorf("%w: %s is not on the allow-list", ErrRefused, addr)
	}
	e := NewEngine(NewRegistry().MustRegister(wireFPs()...), EngineConfig{Dialer: refuse, StopOnRefused: true})
	rep, err := e.Scan(context.Background(), l.target())
	if err != nil || len(rep.Results) != 3 {
		t.Fatalf("Scan: %v %d", err, len(rep.Results))
	}
	for _, r := range rep.Results {
		var re *RefusedError
		var ce *ConnectionError
		if !errors.As(r.Error, &re) || re.By != RefusedByDialer || errors.As(r.Error, &ce) || !strings.Contains(r.Error.Error(), "allow-list") {
			t.Errorf("%v", r.Error)
		}
	}
	if conns, octets := l.seen(); conns != 0 || octets != 0 {
		t.Errorf("listener saw %d connections and %d octets", conns, octets)
	}
	// A *RefusedError from the Dialer is kept as it is.
	own := &RefusedError{Protocol: ProtocolModbus, Addr: "a:1", By: "site policy", Err: errors.New("x")}
	if got := ClassifyDial(ProtocolS7, "b:2", own); got != error(own) {
		t.Errorf("ClassifyDial of a *RefusedError: %v", got)
	}
}

// A Dialer that allows after the attempt ended: the connection is closed
// and Dial fails, so nothing is sent on it.
func TestDialLateAllowRefuses(t *testing.T) {
	l := listenCounting(t)
	ctx, cancel := context.WithCancel(context.Background())
	o := Options{Dialer: func(dctx context.Context, n, a string) (net.Conn, error) {
		cancel()
		<-dctx.Done()
		var d net.Dialer
		return d.DialContext(context.Background(), n, a)
	}}
	c, err := o.Dial(ctx, "tcp", l.target().Addr(), time.Second)
	if c != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("Dial: %v %v", c, err)
	}
	fp := &wireFP{info: Info{Protocol: ProtocolModbus, Network: TCP}}
	ctx2, cancel2 := context.WithCancel(context.Background())
	e := NewEngine(NewRegistry().MustRegister(fp), EngineConfig{Dialer: func(dctx context.Context, n, a string) (net.Conn, error) {
		cancel2()
		var d net.Dialer
		return d.DialContext(context.Background(), n, a)
	}})
	r, _ := e.Detect(ctx2, l.target(), ProtocolModbus)
	if r.Matched || !errors.Is(r.Error, context.Canceled) {
		t.Errorf("Detect: %v", r.Error)
	}
	if _, octets := l.seen(); octets != 0 {
		t.Errorf("listener received %d octets", octets)
	}
}

func TestRefusedErrorText(t *testing.T) {
	e := &RefusedError{Protocol: ProtocolModbus, Addr: "10.0.0.5:502", By: RefusedByAuthorize, Err: errors.New("out of scope")}
	if got, want := e.Error(), "modbus 10.0.0.5:502 refused by authorize: out of scope"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if !errors.Is(e, ErrRefused) || errors.Unwrap(e).Error() != "out of scope" {
		t.Error("Is or Unwrap")
	}
}
