// SPDX-License-Identifier: MIT

package core

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// Options.AfterFunc: stop before the context ends keeps f from being called
// (also when called again); at capacity f is never armed; a stop after f
// started waits for it at most the bound, while f stays counted.
func TestAfterFunc(t *testing.T) {
	t.Run("stopped before the context ends", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) { stoppedBeforeTheEnd(t) })
	})
	t.Run("at capacity", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) { atCapacity(t) })
	})
	t.Run("outlasts the bound", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) { outlastsTheBound(t) })
	})
	t.Run("returns within the bound", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			b := newBudget(4)
			ctx, cancel := context.WithCancel(context.Background())
			stop := Options{budget: b}.AfterFunc(ctx, time.Second, func() { time.Sleep(100 * time.Millisecond) })
			cancel()
			start := time.Now()
			if stop() {
				t.Error("stop reported that it kept a started f from being called")
			}
			if d := time.Since(start); d != 100*time.Millisecond {
				t.Errorf("stop waited %v, want until f returned", d)
			}
			if n := counted(b); n != 0 {
				t.Errorf("after f returned: counted %d", n)
			}
		})
	})
}

func stoppedBeforeTheEnd(t *testing.T) {
	for _, o := range []Options{{}, {budget: newBudget(1)}} {
		ctx, cancel := context.WithCancel(context.Background())
		called := make(chan struct{}, 1)
		stop := o.AfterFunc(ctx, time.Second, func() { called <- struct{}{} })
		first := stop()
		if again := stop(); !first || !again {
			t.Fatalf("stop reported %v, then %v; want that it kept f from being called, twice", first, again)
		}
		cancel()
		synctest.Wait()
		if len(called) != 0 {
			t.Fatal("f was called after stop")
		}
	}
}

func atCapacity(t *testing.T) {
	b := newBudget(1)
	b.add(catProbe, 1)
	ctx, cancel := context.WithCancel(context.Background())
	called := make(chan struct{}, 1)
	stop := Options{budget: b}.AfterFunc(ctx, time.Second, func() { called <- struct{}{} })
	cancel()
	synctest.Wait()
	if len(called) != 0 {
		t.Fatal("f was called at capacity")
	}
	if !stop() {
		t.Fatal("stop: f was not armed, so it was kept from being called")
	}
}

func outlastsTheBound(t *testing.T) {
	{ // one f, running past the bound of its stop
		b := newBudget(4)
		release := make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		stop := Options{budget: b}.AfterFunc(ctx, time.Second, func() { <-release; panic("recovered") })
		cancel()
		synctest.Wait()
		start := time.Now()
		if stop() {
			t.Error("stop reported that it kept a running f from being called")
		}
		if d := time.Since(start); d != time.Second {
			t.Errorf("stop waited %v, want the bound", d)
		}
		if n := counted(b); n != 1 {
			t.Errorf("running f counted %d, want 1", n)
		}
		close(release)
		synctest.Wait()
		if n := counted(b); n != 0 {
			t.Errorf("after f returned: counted %d", n)
		}
	}
}

// The guards of the engine's helpers: facts with nothing to deliver,
// All of an empty registry, and every method of the observed Logger.
func TestHelperGuards(t *testing.T) {
	e := NewEngine(NewRegistry(), EngineConfig{OnProbe: func(ProbeFact) {}})
	if e.facts(context.Background(), nil) {
		t.Error("facts of nothing waited")
	}
	if NewRegistry().All() != nil || (*Registry)(nil).All() != nil {
		t.Error("All of an empty registry")
	}
	fp := &fakeFP{info: Info{Protocol: ProtocolModbus, Network: TCP}}
	if all := NewRegistry().MustRegister(fp).All(); len(all) != 1 || all[0] != fp {
		t.Errorf("All: %v", all)
	}
	b := newBudget(1)
	b.add(catNone, 1) // counts nothing
	if counted(b) != 0 || b.count[catObservation] != 0 {
		t.Error("catNone counted")
	}
	l := observedLogger{l: panicLogger{}, b: b}
	l.Debugf("x")
	l.Infof("x")
	l.Warnf("x")
	l.Errorf("x")
	if n := b.failed.Load(); n != 4 {
		t.Errorf("FailedObservations %d, want 4", n)
	}
}

type panicLogger struct{}

func (panicLogger) Debugf(string, ...any) { panic("debug") }
func (panicLogger) Infof(string, ...any)  { panic("info") }
func (panicLogger) Warnf(string, ...any)  { panic("warn") }
func (panicLogger) Errorf(string, ...any) { panic("error") }

func counted(b *budget) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.count[catProbe]
}
