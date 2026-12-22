// SPDX-License-Identifier: MIT

package core

import (
	"context"
	"sync"
	"time"
)

// ObservationQueue is the number of observations each of an engine's two
// lanes holds for delivery: one the probe facts (EngineConfig.OnProbe),
// the other the log lines and results (Logger, Observer.OnResult). Past it,
// an observation is dropped and counted. The facts that decide nothing
// (see EngineConfig.OnProbe) take at most three quarters of the facts'
// lane. The lane of log lines and results also holds at most 1 MiB of log
// text, and at most 32 MiB of the exchanges (Result.Exchanges) of the
// results it holds for Observer.OnResult; an observation past either is
// dropped and counted the same way (text since v0.16.0, exchanges since
// v0.18.0). Since v0.15.0; one lane held all of them before v0.19.0.
const ObservationQueue = 1024

// factReserve is the part of the facts' lane that only facts of the audit
// trail (ProbeFact.audit) may take: the others are admitted while more than
// it is free, so that no flood of them keeps out a decision.
const factReserve = ObservationQueue / 4

// observationText bounds the octets of log text an engine's lane holds:
// the lines queued and not yet taken for delivery. Past it, a line is
// dropped and counted, as past ObservationQueue.
const observationText = 1 << 20

// observationTrace bounds the octets of exchanges (Result.Exchanges: the
// probes and responses of a result) that an engine's lane holds: in the
// results queued for Observer.OnResult and in the one being delivered.
// Past it, a result is dropped and counted, as past ObservationQueue. A
// delivery the lane abandons no longer counts: it counts in the
// observations' budget (MaxAbandoned) instead.
const observationTrace = 32 << 20

// lane delivers observations of an engine to the application, in the order
// they were queued, on a goroutine of the lane's own. An engine has two,
// each with a budget category of its own: one for the probe facts and one
// for log lines and results, so that a Logger or an OnResult that blocks,
// or a flood of lines, neither delays a fact nor takes its room. No probe, scan or
// dispatcher ever waits for one. It holds at most cap observations,
// maxBytes octets of log text and maxTrace octets of exchanges; past
// those, or while the observations' budget (MaxAbandoned) is full, an
// observation is dropped and counted. A delivery that outlasts its bound
// is abandoned: it keeps running and counts in the budget of abandoned
// observations until it returns, and the lane goes on with a new
// goroutine, while that budget has room. A panic in a delivery is
// recovered, a runtime.Goexit ends only its goroutine; both are counted
// (EngineStats.FailedObservations). The lane has a goroutine only while it
// has observations to deliver.
type lane struct {
	b        *budget
	cat      category // of the deliveries it abandons
	cap      int
	reserve  int // of cap, for the facts of the audit trail
	maxBytes int // of log text queued (observationText)
	maxTrace int // of exchanges queued or being delivered (observationTrace)

	mu     sync.Mutex // guards the fields below and every worker's
	q      []delivery
	bytes  int           // of log text in q
	traced int           // of exchanges in q and in the delivery of worker
	worker *worker       // the goroutine delivering, or nil
	queued uint64        // observations accepted
	done   uint64        // of those, delivered, abandoned or dropped
	wake   chan struct{} // closed when done advances, for flush
}

// delivery is one observation: a call into the application, and how long
// the lane waits for it.
type delivery struct {
	call  func()
	bound time.Duration
	fact  bool // a ProbeFact: dropped facts count in DroppedFacts
	audit bool // a fact of the audit trail: may take the lane's reserve, and counts in DroppedSecurityFacts
	size  int  // octets of log text the delivery holds
	trace int  // octets of exchanges the delivery holds (traceOctets)
}

// traceOctets is the number of octets of the probes and responses in x.
func traceOctets(x []Exchange) int {
	n := 0
	for _, e := range x {
		n += len(e.Probe) + len(e.Response)
	}
	return n
}

// worker is one goroutine of a lane.
type worker struct {
	timer     *time.Timer
	busy      bool      // a delivery is running
	deadline  time.Time // when the running delivery is abandoned
	abandoned bool      // the lane stopped waiting for the running delivery
	trace     int       // octets of exchanges the running delivery holds, while counted in lane.traced
}

func newLane(b *budget, capacity int) *lane {
	return &lane{b: b, cat: catObservation, cap: capacity, maxBytes: observationText, maxTrace: observationTrace}
}

// newFactLane returns the lane of an engine's probe facts.
func newFactLane(b *budget) *lane {
	return &lane{b: b, cat: catFact, cap: ObservationQueue, reserve: factReserve}
}

// add queues an observation, or drops and counts it. It never waits.
func (l *lane) add(d delivery) {
	l.mu.Lock()
	defer l.mu.Unlock()
	room := l.cap
	if !d.audit {
		room -= l.reserve
	}
	if len(l.q) >= room || l.bytes+d.size > l.maxBytes || l.traced+d.trace > l.maxTrace ||
		(l.worker == nil && !l.b.admit(l.cat)) {
		l.drop(d)
		return
	}
	l.q = append(l.q, d)
	l.bytes += d.size
	l.traced += d.trace
	l.queued++
	if l.worker == nil {
		l.start()
	}
}

// drop counts an observation that is not delivered. Call with l.mu held.
func (l *lane) drop(d delivery) {
	if d.fact {
		l.b.dropped.Add(1)
		if d.audit {
			l.b.droppedAudit.Add(1)
		}
	} else {
		l.b.droppedObs.Add(1)
	}
}

// start starts a goroutine that delivers the queue. Call with l.mu held.
func (l *lane) start() {
	w := &worker{}
	l.worker = w
	go l.work(w)
}

// advance records n observations as delivered, abandoned or dropped. Call
// with l.mu held.
func (l *lane) advance(n uint64) {
	l.done += n
	if l.wake != nil {
		close(l.wake)
		l.wake = nil
	}
}

// work delivers the queue until it is empty, or until the lane abandons
// the delivery that is running.
func (l *lane) work(w *worker) {
	exited := true
	defer func() {
		if exited {
			// runtime.Goexit in a delivery: the lane goes on without this
			// goroutine.
			l.b.failed.Add(1)
			l.mu.Lock()
			if !l.finish(w) && l.worker == w {
				l.worker = nil
				if len(l.q) > 0 {
					l.start()
				}
			}
			l.mu.Unlock()
		}
		if w.timer != nil {
			w.timer.Stop()
		}
	}()
	for {
		l.mu.Lock()
		if len(l.q) == 0 {
			l.worker = nil
			l.mu.Unlock()
			exited = false
			return
		}
		d := l.q[0]
		l.q[0] = delivery{}
		l.q = l.q[1:]
		l.bytes -= d.size
		w.busy, w.deadline, w.trace = true, time.Now().Add(d.bound), d.trace
		l.mu.Unlock()
		if w.timer == nil {
			w.timer = time.AfterFunc(d.bound, func() { l.stall(w) })
		} else {
			w.timer.Reset(d.bound)
		}
		if !contained(d.call) {
			l.b.failed.Add(1)
		}
		w.timer.Stop()
		l.mu.Lock()
		gone := l.finish(w)
		l.mu.Unlock()
		if gone {
			exited = false
			return
		}
	}
}

// finish records the end of w's delivery and reports whether the lane had
// abandoned it: w is then no longer the lane's, and its delivery, which
// counted as an abandoned observation, has returned at last. Call with l.mu
// held.
func (l *lane) finish(w *worker) (abandoned bool) {
	w.busy = false
	l.traced -= w.trace
	w.trace = 0
	if w.abandoned {
		w.abandoned = false
		l.b.add(l.cat, -1)
		return true
	}
	l.advance(1)
	return false
}

// stall abandons w's delivery once its bound has passed: the delivery
// counts as an abandoned observation until it returns, and the lane goes
// on with a new goroutine while that budget has room. When it has none,
// the queued observations are dropped and counted.
func (l *lane) stall(w *worker) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !w.busy || w.abandoned || time.Now().Before(w.deadline) {
		return // a delivery that ended, or a timer of an earlier one
	}
	w.abandoned = true
	l.traced -= w.trace
	w.trace = 0
	l.b.add(l.cat, 1)
	l.advance(1)
	l.worker = nil
	if len(l.q) == 0 {
		return
	}
	if l.b.admit(l.cat) {
		l.start()
		return
	}
	for _, d := range l.q {
		l.drop(d)
		l.traced -= d.trace
	}
	l.advance(uint64(len(l.q)))
	l.q, l.bytes = nil, 0
}

// mark returns the number of observations accepted so far, for flush.
func (l *lane) mark() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.queued
}

// flush waits until the first target observations have been delivered,
// abandoned or dropped, or until ctx ends.
func (l *lane) flush(ctx context.Context, target uint64) error {
	l.mu.Lock()
	for l.done < target {
		if l.wake == nil {
			l.wake = make(chan struct{})
		}
		wake := l.wake
		l.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
			return ctx.Err()
		}
		l.mu.Lock()
	}
	l.mu.Unlock()
	return nil
}

// Flush waits until the observations the engine queued before the call
// (log lines, Observer.OnResult calls and probe facts, see
// EngineConfig.OnProbe) have been delivered, or abandoned at their bound,
// or dropped, or until ctx ends, and then returns ctx's error. Each
// delivery is waited for at most its bound (the target's per-operation
// timeout), and each lane holds at most ObservationQueue observations, so
// Flush returns in bounded time whatever ctx. Use it before exiting, to
// let the observers see what the last scans did. Since v0.15.0.
func (e *Engine) Flush(ctx context.Context) error {
	if e == nil || e.lane == nil {
		return nil
	}
	facts, others := e.facts.mark(), e.lane.mark()
	if err := e.facts.flush(ctx, facts); err != nil {
		return err
	}
	return e.lane.flush(ctx, others)
}
