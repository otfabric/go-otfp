// SPDX-License-Identifier: MIT

package core

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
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

// The guards of the engine's helpers: All of an empty registry, and every
// method of the observed Logger, which a panic in the application's Logger
// does not reach.
func TestHelperGuards(t *testing.T) {
	if NewRegistry().All() != nil || (*Registry)(nil).All() != nil {
		t.Error("All of an empty registry")
	}
	fp := &fakeFP{info: Info{Protocol: ProtocolModbus, Network: TCP}}
	if all := NewRegistry().MustRegister(fp).All(); len(all) != 1 || all[0] != fp {
		t.Errorf("All: %v", all)
	}
	synctest.Test(t, func(t *testing.T) {
		b := newBudget(1)
		l := observedLogger{l: panicLogger{}, lane: newLane(b, 8), bound: time.Second}
		l.Debugf("x")
		l.Infof("x")
		l.Warnf("x")
		l.Errorf("x")
		synctest.Wait()
		if n := b.failed.Load(); n != 4 {
			t.Errorf("FailedObservations %d, want 4", n)
		}
	})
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

// The observation lane: past its capacity an observation is dropped and
// counted (facts in DroppedFacts, the others in DroppedObservations); a
// delivery that calls runtime.Goexit ends only its goroutine and the lane
// goes on; Flush returns when its context ends before the queue is
// delivered, and at once for an engine without a lane.
func TestObservationLane(t *testing.T) {
	t.Run("capacity", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			b := newBudget(4)
			l := newLane(b, 2)
			release := make(chan struct{})
			l.add(delivery{call: func() { <-release }, bound: time.Hour})
			synctest.Wait() // the first is running, the queue is empty
			for range 2 {
				l.add(delivery{call: func() {}, bound: time.Hour})
			}
			l.add(delivery{call: func() {}, bound: time.Hour, fact: true})
			l.add(delivery{call: func() {}, bound: time.Hour})
			if d, o := b.dropped.Load(), b.droppedObs.Load(); d != 1 || o != 1 {
				t.Errorf("dropped %d facts and %d observations, want 1 and 1", d, o)
			}
			close(release)
			synctest.Wait()
			if err := l.flush(context.Background(), l.mark()); err != nil {
				t.Error(err)
			}
		})
	})
	t.Run("Goexit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			b := newBudget(4)
			l := newLane(b, 8)
			var ran atomic.Int64
			l.add(delivery{call: func() { runtime.Goexit() }, bound: time.Hour})
			l.add(delivery{call: func() { ran.Add(1) }, bound: time.Hour})
			synctest.Wait()
			if ran.Load() != 1 || b.failed.Load() != 1 {
				t.Errorf("ran %d after a Goexit, failed %d; want 1 and 1", ran.Load(), b.failed.Load())
			}
			// A Goexit after the lane abandoned the delivery.
			release := make(chan struct{})
			l.add(delivery{call: func() { <-release; runtime.Goexit() }, bound: time.Second})
			time.Sleep(2 * time.Second)
			synctest.Wait()
			if n := counted(b); n != 0 {
				t.Errorf("counted %d probes", n)
			}
			b.mu.Lock()
			n := b.count[catObservation]
			b.mu.Unlock()
			if n != 1 {
				t.Errorf("%d abandoned observations, want 1", n)
			}
			close(release)
			synctest.Wait()
			b.mu.Lock()
			n = b.count[catObservation]
			b.mu.Unlock()
			if n != 0 || b.failed.Load() != 2 {
				t.Errorf("after it ended: %d abandoned, %d failed", n, b.failed.Load())
			}
		})
	})
	t.Run("stale timer", func(t *testing.T) {
		// A watchdog that fires after its delivery ended, or that was reset
		// for a later delivery whose bound has not passed, abandons nothing.
		b := newBudget(4)
		l := newLane(b, 8)
		for _, w := range []*worker{
			{},
			{busy: true, deadline: time.Now().Add(time.Hour)},
			{busy: true, abandoned: true},
		} {
			l.stall(w)
		}
		b.mu.Lock()
		n := b.count[catObservation]
		b.mu.Unlock()
		if n != 0 || l.done != 0 {
			t.Errorf("a stale watchdog abandoned %d, advanced %d", n, l.done)
		}
	})
	t.Run("text bound", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			b := newBudget(4)
			l := newLane(b, 8)
			l.maxBytes = 10
			release := make(chan struct{})
			l.add(delivery{call: func() { <-release }, bound: time.Hour, size: 4})
			synctest.Wait() // taken for delivery: its text no longer counts
			l.add(delivery{call: func() {}, bound: time.Hour, size: 6})
			l.add(delivery{call: func() {}, bound: time.Hour, size: 4})
			l.add(delivery{call: func() {}, bound: time.Hour, size: 1}) // 11 octets: dropped
			l.add(delivery{call: func() {}, bound: time.Hour})          // no text: queued
			l.mu.Lock()
			queued, held := len(l.q), l.bytes
			l.mu.Unlock()
			if queued != 3 || held != 10 || b.droppedObs.Load() != 1 {
				t.Errorf("queued %d holding %d octets, dropped %d; want 3, 10 and 1", queued, held, b.droppedObs.Load())
			}
			close(release)
			err := l.flush(context.Background(), l.mark())
			l.mu.Lock()
			held = l.bytes
			l.mu.Unlock()
			if err != nil || held != 0 {
				t.Errorf("after delivery: %v, %d octets held", err, held)
			}
		})
	})
	t.Run("exchange bound", func(t *testing.T) {
		// The exchanges of the delivery running and of those queued count;
		// a delivery past the bound is dropped; one that ends or is
		// abandoned, and those dropped when the budget is full, no longer
		// count.
		traced := func(l *lane) int {
			l.mu.Lock()
			defer l.mu.Unlock()
			return l.traced
		}
		synctest.Test(t, func(t *testing.T) {
			b := newBudget(4)
			l := newLane(b, 8)
			l.maxTrace = 10
			release := make(chan struct{})
			l.add(delivery{call: func() { <-release }, bound: time.Second, trace: 4})
			synctest.Wait() // running: its exchanges still count
			l.add(delivery{call: func() {}, bound: time.Hour, trace: 6})
			l.add(delivery{call: func() {}, bound: time.Hour, trace: 1}) // 11 octets: dropped
			l.add(delivery{call: func() {}, bound: time.Hour})           // no exchanges: queued
			l.mu.Lock()
			queued := len(l.q)
			l.mu.Unlock()
			if n := traced(l); queued != 2 || n != 10 || b.droppedObs.Load() != 1 {
				t.Errorf("queued %d holding %d octets, dropped %d; want 2, 10 and 1", queued, n, b.droppedObs.Load())
			}
			time.Sleep(2 * time.Second) // the first is abandoned, the others delivered
			synctest.Wait()
			l.mu.Lock()
			done := l.done
			l.mu.Unlock()
			if n := traced(l); n != 0 || done != 3 {
				t.Errorf("after an abandon and two deliveries: %d octets held, %d done", n, done)
			}
			close(release)
			synctest.Wait()
			if n := traced(l); n != 0 {
				t.Errorf("after the abandoned delivery returned: %d octets held", n)
			}
		})
		synctest.Test(t, func(t *testing.T) {
			b := newBudget(1)
			l := newLane(b, 8)
			release := make(chan struct{})
			l.add(delivery{call: func() { <-release }, bound: time.Second, trace: 4})
			l.add(delivery{call: func() {}, bound: time.Hour, trace: 5})
			time.Sleep(2 * time.Second) // abandoned with the budget full: the queue is dropped
			synctest.Wait()
			if n := traced(l); n != 0 || b.droppedObs.Load() != 1 {
				t.Errorf("after the queue was dropped: %d octets held, %d dropped", n, b.droppedObs.Load())
			}
			close(release)
		})
	})
	t.Run("Flush", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			e := NewEngine(NewRegistry(), EngineConfig{})
			release := make(chan struct{})
			e.lane.add(delivery{call: func() { <-release }, bound: time.Hour})
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := e.Flush(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("Flush = %v, want the context's error", err)
			}
			close(release)
			if err := e.Flush(context.Background()); err != nil {
				t.Errorf("Flush = %v", err)
			}
			var nilEngine *Engine
			if nilEngine.Flush(ctx) != nil || (&Engine{}).Flush(ctx) != nil {
				t.Error("Flush of a nil or zero Engine")
			}
		})
	})
}

// A job abandoned in a step of no category (a library wait for a job that
// counts itself) counts nothing; when it goes on into a step of a
// category, it counts there until it ends, once.
func TestAJobAbandonedInALibraryWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBudget(4)
		j := newJob(b, catNone)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		next, end := make(chan struct{}), make(chan struct{})
		entered := make(chan struct{})
		j.start(func() {
			<-next
			j.mu.Lock()
			j.enter(catProbe)
			j.enter(catProbe) // a second step counts nothing more
			j.mu.Unlock()
			close(entered)
			<-end
		})
		if !j.wait(ctx) {
			t.Fatal("the job was not abandoned")
		}
		if n := counted(b); n != 0 {
			t.Errorf("abandoned in a library wait: %d counted, want 0", n)
		}
		close(next)
		<-entered
		b.mu.Lock()
		n, total := b.count[catProbe], b.total[catProbe]
		b.mu.Unlock()
		if n != 1 || total != 1 {
			t.Errorf("in a step of application code: %d counted, %d in all; want 1 and 1", n, total)
		}
		close(end)
		synctest.Wait()
		b.mu.Lock()
		n, total = b.count[catProbe], b.total[catProbe]
		b.mu.Unlock()
		if n != 0 || total != 1 {
			t.Errorf("after it ended: %d counted, %d in all; want 0 and 1", n, total)
		}
	})
}

func TestClip(t *testing.T) {
	short := strings.Repeat("a", maxLogLine)
	if clip(short) != short {
		t.Error("a line of maxLogLine octets was cut")
	}
	long := strings.Repeat("a", maxLogLine-1) + "é" + "b" // the cut falls inside the two-octet character
	got := clip(long)
	if want := strings.Repeat("a", maxLogLine-1) + fmt.Sprintf(" ... (%d octets)", len(long)); got != want {
		t.Errorf("clip = %q..., want the line cut before the character and its length", got[len(got)-30:])
	}
}
