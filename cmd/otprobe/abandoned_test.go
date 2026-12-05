// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"fmt"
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
