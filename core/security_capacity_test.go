// SPDX-License-Identifier: MIT

package core

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// stuckLogger is a Logger whose calls do not return until release ends.
type stuckLogger struct{ release chan struct{} }

func (b stuckLogger) Debugf(string, ...any) { <-b.release }
func (b stuckLogger) Infof(string, ...any)  { <-b.release }
func (b stuckLogger) Warnf(string, ...any)  { <-b.release }
func (b stuckLogger) Errorf(string, ...any) { <-b.release }

// OBS-R03: a Logger that blocks until its budget of abandoned calls is
// full, and a flood of log lines, take none of the room of the facts: the
// refusal of a probe reaches OnProbe at once.
func TestBlockedLoggerDoesNotHoldRefusals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var refused atomic.Int64
		e := NewEngine(NewRegistry(), EngineConfig{
			MaxAbandoned: 2,
			Logger:       stuckLogger{release},
			OnProbe: func(f ProbeFact) {
				if f.Stage == ProbeRefused {
					refused.Add(1)
				}
			},
		})
		target := Target{Timeout: time.Second}
		log := e.options(target).Logger
		for range 2 * ObservationQueue {
			log.Debugf("line")
		}
		start := time.Now()
		e.fact(ProbeFact{Stage: ProbeRefused, Target: target, Err: errors.New("refused")})
		synctest.Wait()
		if refused.Load() != 1 || time.Since(start) != 0 {
			t.Errorf("with the Logger's queue full: %d refusals delivered after %v, want 1 at once", refused.Load(), time.Since(start))
		}
		time.Sleep(5 * time.Second) // the Logger's budget is full now
		e.fact(ProbeFact{Stage: ProbeRefused, Target: target, Err: errors.New("refused")})
		synctest.Wait()
		st := e.Stats()
		if refused.Load() != 2 || st.DroppedFacts != 0 || st.DroppedSecurityFacts != 0 {
			t.Errorf("with the Logger's budget full: %d refusals delivered, stats %+v; want 2 and no fact dropped", refused.Load(), st)
		}
		if st.AbandonedObservations != 2 || st.AbandonedFacts != 0 || st.DroppedObservations == 0 {
			t.Errorf("stats %+v: want 2 abandoned observations, none of them facts, and lines dropped", st)
		}
		close(release)
		synctest.Wait()
	})
}

// OBS-R03: facts that decide nothing (probes not selected) leave a quarter
// of the facts' lane to the audit trail, and each kind's losses count
// apart; a flood of the audit trail stays within the lane.
func TestSkippedFactsLeaveRoomForDecisions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var skipped, refused atomic.Int64
		e := NewEngine(NewRegistry(), EngineConfig{OnProbe: func(f ProbeFact) {
			<-release
			if f.Stage == ProbeRefused {
				refused.Add(1)
			} else {
				skipped.Add(1)
			}
		}})
		target := Target{Timeout: time.Hour}
		skip := ProbeFact{Stage: ProbeSkipped, Skip: SkipNotSelected, Target: target}
		e.fact(skip)
		synctest.Wait() // being delivered: the lane is empty
		for range ObservationQueue {
			e.fact(skip)
		}
		st := e.Stats()
		if st.DroppedFacts != factReserve || st.DroppedSecurityFacts != 0 {
			t.Errorf("after a flood of skips: stats %+v, want %d facts dropped, none of the audit trail", st, factReserve)
		}
		for range factReserve + 7 {
			e.fact(ProbeFact{Stage: ProbeRefused, Target: target})
		}
		st = e.Stats()
		if st.DroppedSecurityFacts != 7 || st.DroppedFacts != factReserve+7 || st.DroppedObservations != 0 {
			t.Errorf("after a flood of refusals: stats %+v, want 7 of the audit trail dropped", st)
		}
		close(release)
		if err := e.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
		if refused.Load() != factReserve || skipped.Load() != ObservationQueue-factReserve+1 {
			t.Errorf("delivered %d refusals and %d skips, want %d and %d", refused.Load(), skipped.Load(), factReserve, ObservationQueue-factReserve+1)
		}
	})
}

// A blocked OnProbe costs the Logger nothing either, Flush waits for both
// lanes within its context, and an abandoned fact is counted as one.
func TestBlockedOnProbeDoesNotHoldTheLogger(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		rec := &countingLogger{}
		e := NewEngine(NewRegistry(), EngineConfig{MaxAbandoned: 1, Logger: rec, OnProbe: func(ProbeFact) { <-release }})
		target := Target{Timeout: time.Second}
		e.fact(ProbeFact{Stage: ProbeRefused, Target: target})
		e.fact(ProbeFact{Stage: ProbeRefused, Target: target})
		e.options(target).Logger.Debugf("line")
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		if err := e.Flush(ctx); !errors.Is(err, context.DeadlineExceeded) || rec.n.Load() != 1 {
			t.Errorf("Flush = %v with OnProbe blocked and %d lines delivered; want the context's error and 1", err, rec.n.Load())
		}
		if err := e.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
		if st := e.Stats(); st.AbandonedFacts != 1 || st.AbandonedObservations != 1 || st.Abandoned != 1 ||
			st.AbandonedObservationsTotal != 1 || st.DroppedSecurityFacts != 1 {
			t.Errorf("stats %+v: want one abandoned fact and one of the audit trail dropped", st)
		}
		close(release)
		synctest.Wait()
		if st := e.Stats(); st.Abandoned != 0 || st.AbandonedFacts != 0 {
			t.Errorf("stats %+v after OnProbe returned: want nothing abandoned", st)
		}
	})
}

type countingLogger struct{ n atomic.Int64 }

func (c *countingLogger) Debugf(string, ...any) { c.n.Add(1) }
func (c *countingLogger) Infof(string, ...any)  { c.n.Add(1) }
func (c *countingLogger) Warnf(string, ...any)  { c.n.Add(1) }
func (c *countingLogger) Errorf(string, ...any) { c.n.Add(1) }

// The facts of the audit trail: what a scan was allowed to send, refused
// and sent. The rest says why a probe was not run at all, or that its
// result was withdrawn.
func TestProbeFactSecurity(t *testing.T) {
	for _, tc := range []struct {
		f    ProbeFact
		want bool
	}{
		{ProbeFact{Stage: ProbeRefused}, true},
		{ProbeFact{Stage: ProbeStarted}, true},
		{ProbeFact{Stage: ProbeFinished}, true},
		{ProbeFact{Stage: ProbeSkipped, Skip: SkipIntrusiveness}, true},
		{ProbeFact{Stage: ProbeSkipped, Skip: SkipNotSelected}, false},
		{ProbeFact{Stage: ProbeSkipped, Skip: SkipEarlyStop}, false},
		{ProbeFact{Stage: ProbeWithdrawn}, false},
	} {
		if got := tc.f.audit(); got != tc.want {
			t.Errorf("%v (%v): audit = %v, want %v", tc.f.Stage, tc.f.Skip, got, tc.want)
		}
	}
}
