// SPDX-License-Identifier: MIT

package core

import (
	"context"
	"net"
	"sync/atomic"
	"time"
)

// ProbeStage is the stage of a probe a ProbeFact reports.
type ProbeStage uint8

// Stages, in the order a probe passes them. A probe's facts are Skipped, or
// Refused, or Started (when the fingerprinter is called) and Finished, and,
// in a parallel scan whose early stop cancelled it, Withdrawn after
// Finished.
const (
	// ProbeSkipped: the engine planned the probe, or found it in the
	// registry, and did not run it; Skip says why. Nothing was sent and no
	// decision was asked.
	ProbeSkipped ProbeStage = iota + 1
	// ProbeRefused: a decision refused the probe (Authorize, or Engine.Detect
	// above MaxIntrusiveness). Nothing was sent; Err is the *RefusedError.
	ProbeRefused
	// ProbeStarted: the probe was allowed and is handed to the
	// fingerprinter. Nothing is known to be sent yet.
	ProbeStarted
	// ProbeFinished: the engine settled the probe's result, after
	// Observer.OnResult: the fingerprinter returned, or it was not called
	// because OnStart did not return normally, or it or a callback ended
	// its goroutine. Counts says what the probe's connections carried.
	ProbeFinished
	// ProbeWithdrawn: in a parallel scan, an early stop cancelled the probe
	// while it ran; its result is not in the Report.
	ProbeWithdrawn
)

// String returns "skipped", "refused", "started", "finished" or
// "withdrawn".
func (s ProbeStage) String() string {
	switch s {
	case ProbeSkipped:
		return "skipped"
	case ProbeRefused:
		return "refused"
	case ProbeStarted:
		return "started"
	case ProbeFinished:
		return "finished"
	case ProbeWithdrawn:
		return "withdrawn"
	}
	return "unknown"
}

// SkipReason says why a probe was skipped.
type SkipReason uint8

// Skip reasons.
const (
	// SkipNotSelected: Protocols does not name the protocol, or Exclude
	// does.
	SkipNotSelected SkipReason = iota + 1
	// SkipIntrusiveness: the fingerprinter is graded above
	// MaxIntrusiveness.
	SkipIntrusiveness
	// SkipNotLikely: LikelyOnly, and the target's port is not one of the
	// protocol's while another protocol's is.
	SkipNotLikely
	// SkipEarlyStop: an earlier probe matched with HighConfidenceThreshold
	// (EarlyStop), and the probe does not refine that protocol.
	SkipEarlyStop
	// SkipPortRefused: an earlier probe found the TCP port refusing
	// connections (StopOnRefused).
	SkipPortRefused
	// SkipCancelled: the scan's context ended before the probe started.
	SkipCancelled
)

// String returns a short name: "not selected", "intrusiveness", "not
// likely", "early stop", "port refused" or "cancelled".
func (r SkipReason) String() string {
	switch r {
	case SkipNotSelected:
		return "not selected"
	case SkipIntrusiveness:
		return "intrusiveness"
	case SkipNotLikely:
		return "not likely"
	case SkipEarlyStop:
		return "early stop"
	case SkipPortRefused:
		return "port refused"
	case SkipCancelled:
		return "cancelled"
	}
	return "none"
}

// ProbeCounts is what the connections of one probe carried, counted on
// every connection the fingerprinter opened through Options.Dial (all of
// the built-in fingerprinters' connections). A fingerprinter that dials
// otherwise is not counted.
type ProbeCounts struct {
	// Connections is the number of connections the Dialer opened.
	Connections int
	// Written and Read are the octets written to and read from those
	// connections, TLS records included: written is accepted by the
	// operating system, not known to be received by the device.
	Written, Read uint64
	// Discarded is the number of datagrams a UDP round trip read that were
	// not its answer.
	Discarded int
	// StrayLimit is the number of UDP round trips that ended after
	// internal/wire's MaxStrays such datagrams.
	StrayLimit int
	// ReadLimit is the number of reads that stopped at their bound before
	// the end of a frame, and of datagrams that filled the read buffer.
	ReadLimit int
	// TraceLimit is the number of exchanges left out of the trace
	// (Options.Trace) because it was full.
	TraceLimit int
}

// Anomaly is an event of a response that a fingerprinter tolerated or a
// bound it applied, for Options.Note.
type Anomaly uint8

// Anomalies; each counts in the field of ProbeCounts of the same name.
const (
	AnomalyDiscarded Anomaly = iota + 1
	AnomalyStrayLimit
	AnomalyReadLimit
	AnomalyTraceLimit
)

// ProbeFact is one fact of one probe, for EngineConfig.OnProbe. It is a
// value: changing it changes nothing in the engine. Target.TLS and Err are
// shared.
type ProbeFact struct {
	Stage ProbeStage
	// Scan identifies the Scan or Detect call: the same in every fact and
	// Probe of it, and different for every call.
	Scan string
	// DetectionID identifies the attempt, as Probe.DetectionID and the
	// result's DetectionID. Empty for ProbeSkipped.
	DetectionID string
	// Target is the endpoint as the caller gave it; Protocol the
	// fingerprinter's.
	Target   Target
	Protocol Protocol
	// Skip is why a ProbeSkipped probe was not run.
	Skip SkipReason
	// Err is the *RefusedError of ProbeRefused, and the result's Error of
	// ProbeFinished (nil when the fingerprinter decided).
	Err error
	// Matched and Confidence are the result's, for ProbeFinished.
	Matched    bool
	Confidence Confidence
	// Duration is how long the fingerprinter ran, for ProbeFinished.
	Duration time.Duration
	// Counts is what the probe's connections carried, for ProbeFinished.
	Counts ProbeCounts
}

// meter counts what the connections of one probe carry.
type meter struct {
	conns, discarded, strays, readLimit, traceLimit atomic.Int64
	written, read                                   atomic.Uint64
}

func (m *meter) counts() ProbeCounts {
	return ProbeCounts{
		Connections: int(m.conns.Load()),
		Written:     m.written.Load(), Read: m.read.Load(),
		Discarded: int(m.discarded.Load()), StrayLimit: int(m.strays.Load()),
		ReadLimit: int(m.readLimit.Load()), TraceLimit: int(m.traceLimit.Load()),
	}
}

// Note counts an anomaly in the facts of the probe these options belong to
// (EngineConfig.OnProbe). Without OnProbe, and for options the engine did
// not make, it does nothing. It is safe for concurrent use.
func (o Options) Note(a Anomaly) {
	if o.meter == nil {
		return
	}
	switch a {
	case AnomalyDiscarded:
		o.meter.discarded.Add(1)
	case AnomalyStrayLimit:
		o.meter.strays.Add(1)
	case AnomalyReadLimit:
		o.meter.readLimit.Add(1)
	case AnomalyTraceLimit:
		o.meter.traceLimit.Add(1)
	}
}

// meteredConn counts the octets of one connection of a probe.
type meteredConn struct {
	net.Conn
	m *meter
}

func (c meteredConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.m.read.Add(uint64(n))
	}
	return n, err
}

func (c meteredConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.m.written.Add(uint64(n))
	}
	return n, err
}

// fact delivers f to OnProbe, which is set, on a goroutine of its own and
// waits for it until ctx ends or the observation's bound
// (observationBound) passes, so that neither a panic nor runtime.Goexit in
// it reaches the probe and a blocking OnProbe holds nothing for longer. A
// call it stops waiting for counts in the engine's budget of abandoned
// observations until it returns; at that budget's bound the fact is
// dropped and counted (EngineStats.DroppedFacts), and no probe is refused.
// It reports whether it stopped waiting because ctx ended: a probe whose
// OnProbe outlasts only the bound goes on.
func (e *Engine) fact(ctx context.Context, f ProbeFact) bool {
	return e.facts(ctx, []ProbeFact{f})
}

// facts delivers fs, which are about one target, in order on one goroutine,
// as fact does.
func (e *Engine) facts(ctx context.Context, fs []ProbeFact) bool {
	if len(fs) == 0 {
		return false
	}
	if !e.budget.admit(catObservation) {
		e.budget.dropped.Add(uint64(len(fs)))
		return false
	}
	on := e.config.OnProbe
	j := newJob(e.budget, catObservation)
	j.start(func() {
		for _, f := range fs {
			func() {
				defer func() { _ = recover() }()
				on(f)
			}()
		}
	})
	wctx, cancel := context.WithTimeout(ctx, e.observationBound(fs[0].Target))
	defer cancel()
	return j.wait(wctx) && ctx.Err() != nil
}
