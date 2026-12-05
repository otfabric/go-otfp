// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-otfp/core"
)

// heldFP is a fingerprinter that does not honour its context: it returns
// only once release is closed, so the engine abandons it when the scan's
// context ends.
type heldFP struct{ release chan struct{} }

func (heldFP) Info() core.Info {
	return core.Info{Protocol: core.ProtocolModbus, Network: core.TCP, Ports: []int{502}}
}

func (f heldFP) Detect(context.Context, core.Target, core.Options) (core.Result, error) {
	<-f.release
	return core.NoMatch(core.ProtocolModbus), nil
}

// TestAnAbandonedProbe: a probe the engine stopped waiting for is a
// timeout when the scan's deadline ended it (--deadline: exit 5, JSON kind
// "timeout"), and neither internal nor transport when the scan was
// cancelled.
func TestAnAbandonedProbe(t *testing.T) {
	for _, c := range []struct {
		name string
		end  func(context.Context) (context.Context, context.CancelFunc)
		kind kind
		code int
		json string
	}{
		{"deadline", func(ctx context.Context) (context.Context, context.CancelFunc) {
			return context.WithTimeout(ctx, 20*time.Millisecond)
		}, kindTimeout, exitTimeout, "timeout"},
		{"cancelled", func(ctx context.Context) (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(ctx)
			time.AfterFunc(20*time.Millisecond, cancel)
			return ctx, cancel
		}, "", exitFindings, "io"},
	} {
		t.Run(c.name, func(t *testing.T) {
			fp := heldFP{release: make(chan struct{})}
			defer close(fp.release)
			e := core.NewEngine(core.NewRegistry().MustRegister(fp), core.DefaultEngineConfig())
			ctx, cancel := c.end(context.Background())
			defer cancel()
			report, err := e.Scan(ctx, core.Target{Host: "127.0.0.1", Port: 502, Timeout: time.Hour})
			if err != nil && !errors.Is(err, ctx.Err()) {
				t.Fatalf("Scan: %v", err)
			}
			if len(report.Results) != 1 {
				t.Fatalf("results = %v, want the one abandoned probe", report.Results)
			}
			r := report.Results[0]
			if !errors.Is(r.Error, core.ErrAbandoned) {
				t.Fatalf("result error = %v, want core.ErrAbandoned", r.Error)
			}
			if got := resultKind(r.Error); got != c.kind {
				t.Errorf("resultKind = %q, want %q", got, c.kind)
			}
			if got := outcome([]scan{{report: report}}); got != c.code {
				t.Errorf("outcome = %d, want %d", got, c.code)
			}
			if got := errorKind(r.Error); got != c.json {
				t.Errorf("JSON kind = %q, want %q", got, c.json)
			}
		})
	}
}

// TestAProbeNotStarted: a probe the engine did not start because the
// scan's context had ended is a timeout after --deadline, and neither
// internal nor transport after an interrupt.
func TestAProbeNotStarted(t *testing.T) {
	e := core.NewEngine(core.NewRegistry().MustRegister(heldFP{}), core.DefaultEngineConfig())
	target := core.Target{Host: "127.0.0.1", Port: 502}
	expired, cancel := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer cancel()
	interrupted, stop := context.WithCancel(context.Background())
	stop()
	for _, c := range []struct {
		name string
		ctx  context.Context
		kind kind
	}{
		{"deadline", expired, kindTimeout},
		{"cancelled", interrupted, ""},
	} {
		r, err := e.Detect(c.ctx, target, core.ProtocolModbus)
		if err == nil {
			err = r.Error
		}
		if !errors.Is(err, c.ctx.Err()) {
			t.Fatalf("%s: Detect = %v, want the context's error", c.name, err)
		}
		if got := resultKind(err); got != c.kind {
			t.Errorf("%s: resultKind = %q, want %q", c.name, got, c.kind)
		}
		if got, want := errorKind(err) == "timeout", c.kind == kindTimeout; got != want {
			t.Errorf("%s: JSON kind = %q", c.name, errorKind(err))
		}
	}
	// A fingerprinter's own error that wraps a deadline keeps its kind.
	own := &core.DetectError{Protocol: core.ProtocolModbus, Op: "read", Err: fmt.Errorf("read: %w", context.DeadlineExceeded)}
	if got := resultKind(own); got != kindTransport {
		t.Errorf("a fingerprinter's DetectError: resultKind = %q, want %q", got, kindTransport)
	}
	if got := errorKind(own); got != "io" {
		t.Errorf("a fingerprinter's DetectError: JSON kind = %q, want io", got)
	}
}

// matchFP matches at once, logging through the Logger of its Options.
type matchFP struct{}

func (matchFP) Info() core.Info {
	return core.Info{Protocol: core.ProtocolModbus, Network: core.TCP, Ports: []int{502}}
}

func (matchFP) Detect(_ context.Context, _ core.Target, o core.Options) (core.Result, error) {
	o.Log().Debugf("otfp: modbus exchange")
	return core.Match(core.ProtocolModbus, core.ConfidenceCertain, "test"), nil
}

type panickingLogger struct{}

func (panickingLogger) Debugf(string, ...any) { panic("Debugf") }
func (panickingLogger) Infof(string, ...any)  { panic("Infof") }
func (panickingLogger) Warnf(string, ...any)  { panic("Warnf") }
func (panickingLogger) Errorf(string, ...any) { panic("Errorf") }

type panickingResult struct{}

func (panickingResult) OnStart(core.Protocol, core.Target) {}
func (panickingResult) OnResult(core.Result)               { panic("OnResult") }

// TestAFailingObserverKeepsTheOutcome: a Logger (the engine's and a
// fingerprinter's calls) and an Observer.OnResult that panic change no
// result: the match stands and the exit code is 0, not 10 (internal).
func TestAFailingObserverKeepsTheOutcome(t *testing.T) {
	cfg := core.DefaultEngineConfig()
	cfg.Logger, cfg.Observer = panickingLogger{}, panickingResult{}
	e := core.NewEngine(core.NewRegistry().MustRegister(matchFP{}), cfg)
	report, err := e.Scan(context.Background(), core.Target{Host: "127.0.0.1", Port: 502})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	_ = e.Flush(context.Background()) // the observations are delivered after Scan
	if len(report.Results) != 1 || !report.Results[0].Matched || report.Results[0].Error != nil {
		t.Fatalf("results = %+v, want the match", report.Results)
	}
	if got := outcome([]scan{{report: report}}); got != exitOK {
		t.Errorf("outcome = %d, want %d", got, exitOK)
	}
	if st := e.Stats(); st.FailedObservations == 0 {
		t.Errorf("stats %+v: the failures are not counted", st)
	}
}

// TestTheProbeBoundIsATimeout: under a context that never ends, a probe the
// engine stops waiting for at its own bound (EngineConfig.ProbeTimeout) is
// a timeout: exit 5, JSON kind "timeout".
func TestTheProbeBoundIsATimeout(t *testing.T) {
	fp := heldFP{release: make(chan struct{})}
	defer close(fp.release)
	cfg := core.DefaultEngineConfig()
	cfg.ProbeTimeout = 20 * time.Millisecond
	e := core.NewEngine(core.NewRegistry().MustRegister(fp), cfg)
	report, err := e.Scan(context.Background(), core.Target{Host: "127.0.0.1", Port: 502, Timeout: time.Hour})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(report.Results) != 1 || !errors.Is(report.Results[0].Error, core.ErrAbandoned) {
		t.Fatalf("results = %v, want the abandoned probe", report.Results)
	}
	r := report.Results[0]
	if got := resultKind(r.Error); got != kindTimeout {
		t.Errorf("resultKind = %q, want %q", got, kindTimeout)
	}
	if got := outcome([]scan{{report: report}}); got != exitTimeout {
		t.Errorf("outcome = %d, want %d", got, exitTimeout)
	}
	if got := errorKind(r.Error); got != "timeout" {
		t.Errorf("JSON kind = %q, want timeout", got)
	}
}

// panicOnProbeLine is a stderr that panics on the --debug start line.
type panicOnProbeLine struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *panicOnProbeLine) Write(p []byte) (int, error) {
	if bytes.HasPrefix(p, []byte("probe ")) {
		panic("stderr")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

// TestDebugLinesOnlyObserve: the --debug lines are observations. A start
// line that fails does not stop its probe: the match stands and the exit
// code is 0, not 10 (internal). And the lines that work reach stderr
// before otprobe returns.
func TestDebugLinesOnlyObserve(t *testing.T) {
	target := addr(modbus(t))
	var failing panicOnProbeLine
	var out bytes.Buffer
	if code := run(context.Background(), []string{"detect", target, "--protocol", "modbus", "--debug"}, &out, &failing); code != exitOK {
		t.Fatalf("exit %d with a failing --debug start line, want %d\nstdout: %s\nstderr: %s", code, exitOK, out.String(), failing.buf.String())
	}
	code, stdout, stderr := exec("detect", target, "--protocol", "modbus", "--debug")
	if code != exitOK {
		t.Fatalf("exit %d, want %d\nstdout: %s\nstderr: %s", code, exitOK, stdout, stderr)
	}
	for _, want := range []string{"probe modbus tcp://" + target, "  -> modbus matched"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr has no %q:\n%s", want, stderr)
		}
	}
}
