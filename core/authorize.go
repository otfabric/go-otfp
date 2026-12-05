// SPDX-License-Identifier: MIT

package core

import (
	"context"
	"errors"
	"fmt"
)

// Probe is one run of a fingerprinter against one target, as the engine
// plans it and as EngineConfig.Authorize decides it.
//
// What identifies the endpoint is a network address the caller named:
// Target.Host and Target.Port as given, not the address a name resolves
// to (the Dialer sees that). Nothing in a Probe comes from the device.
type Probe struct {
	// Scan identifies the Scan or Detect call the probe belongs to. It is
	// the same in every Probe and ProbeFact of that call, and empty in
	// what Engine.Plan returns and when neither Authorize nor OnProbe is
	// set.
	Scan string
	// DetectionID identifies this attempt: the probe's Result and its
	// ProbeFacts carry the same value. Empty in what Engine.Plan returns
	// and when neither Authorize nor OnProbe is set.
	DetectionID string
	// Target is the endpoint, as the caller gave it. Target.TLS is shared
	// and must not be modified.
	Target Target
	// Protocol is what the fingerprinter detects.
	Protocol Protocol
	// Mode is the engine's mode: in ModeIdentify the fingerprinter also
	// sends the protocol's read-only identity requests.
	Mode Mode
	// Intrusiveness is the fingerprinter's grade (Info.Intrusiveness), and
	// MaxIntrusiveness what the engine allows it to use for optional
	// read-only steps (Options.MaxIntrusiveness).
	Intrusiveness, MaxIntrusiveness Intrusiveness
	// Description summarises what the fingerprinter sends
	// (Info.Description).
	Description string
}

// Authorizer decides whether the engine may run one probe. It returns nil
// to allow it and an error to refuse it. A refused probe sends nothing: the
// engine does not call the fingerprinter, and so dials nothing. Its result
// has Matched false and Error a *RefusedError that wraps the error
// returned, and the scan goes on with the next probe.
//
// The decision is supplemental: it is asked after the engine's own
// selection (Protocols, Exclude, MaxIntrusiveness, LikelyOnly, the early
// stop) and can only refuse what that selection runs. It grants one
// attempt of one fingerprinter: every connection that fingerprinter opens
// for it, through the Dialer, which still decides each destination, and
// within the Mode and MaxIntrusiveness of the Probe. The grant ends when the
// fingerprinter returns. It is asked again for every probe of every scan.
//
// ctx is the context of the probe: the scan's, which in a parallel scan an
// early stop also ends. The engine sets no deadline of its own. An
// Authorizer that does not return normally refuses: a panic, and a call of
// runtime.Goexit, which ends only the goroutine the engine runs the
// decision on. One that returns nil after ctx ended refuses too, and while
// it has not returned nothing is sent: when ctx ends first the engine
// refuses the probe without waiting for the decision, whose answer is then
// ignored. Such an abandoned decision keeps running and counts against
// EngineConfig.MaxAbandoned until it returns; at that bound new probes are
// refused before Authorize is called (RefusedByCapacity). A refusal is the
// error of the probe's result and, with EngineConfig.OnProbe, a
// ProbeRefused fact.
//
// The engine calls it on a goroutine of its own, with no lock of the engine
// held, concurrently with EngineConfig.Parallel and with other scans; it
// must be safe for concurrent use. It may call the engine.
type Authorizer func(ctx context.Context, p Probe) error

// ErrRefused is matched (errors.Is) by every *RefusedError. A Dialer that
// refuses a destination returns an error that wraps it, such as
// fmt.Errorf("%w: %s not allowed", core.ErrRefused, addr): ClassifyDial
// then reports a *RefusedError instead of a *ConnectionError.
var ErrRefused = errors.New("refused")

// ErrCallbackExited is the cause of an error for application code that
// ended its goroutine with runtime.Goexit instead of returning.
var ErrCallbackExited = errors.New("it called runtime.Goexit")

// ErrLateDecision is the cause of a refusal for a decision that had not
// allowed a probe when the probe's context ended.
var ErrLateDecision = errors.New("the probe's context ended before the decision allowed it")

// errIntrusiveness is the cause of a refusal for Engine.Detect of a
// fingerprinter graded above the engine's MaxIntrusiveness.
var errIntrusiveness = errors.New("the fingerprinter sends more than the engine's MaxIntrusiveness allows")

// Refusers: RefusedError.By.
const (
	// RefusedByAuthorize is a refusal of EngineConfig.Authorize.
	RefusedByAuthorize = "authorize"
	// RefusedByDialer is a Dialer error that wraps ErrRefused.
	RefusedByDialer = "dialer"
	// RefusedByIntrusiveness is Engine.Detect of a fingerprinter whose
	// Info.Intrusiveness exceeds EngineConfig.MaxIntrusiveness.
	RefusedByIntrusiveness = "intrusiveness"
)

// RefusedError is a probe, or a connection of a probe, that a decision
// refused before anything was sent on it. It matches ErrRefused.
type RefusedError struct {
	Protocol Protocol
	// Addr is the target, "host:port".
	Addr string
	// By names the decision: RefusedByAuthorize, RefusedByDialer or
	// RefusedByIntrusiveness.
	By string
	// Err is the decision's error, or why the decision failed: a panic,
	// ErrCallbackExited, or ErrLateDecision with the context's error.
	Err error
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("%s %s refused by %s: %v", e.Protocol.Slug(), e.Addr, e.By, e.Err)
}

// Unwrap returns the decision's error.
func (e *RefusedError) Unwrap() error { return e.Err }

// Is reports whether target is ErrRefused.
func (e *RefusedError) Is(target error) bool { return target == ErrRefused }

// decide asks the Authorizer about p on a goroutine of its own, so that
// neither a panic nor runtime.Goexit in it reaches the probe, and refuses
// without waiting when ctx ends first. A decision it stops waiting for
// counts in the engine's budget of abandoned calls until it returns.
func (e *Engine) decide(ctx context.Context, p Probe) error {
	refuse := func(err error) error {
		return &RefusedError{Protocol: p.Protocol, Addr: p.Target.Addr(), By: RefusedByAuthorize, Err: err}
	}
	if err := ctx.Err(); err != nil {
		return refuse(fmt.Errorf("%w: %w", ErrLateDecision, err))
	}
	var (
		derr     error
		returned bool
	)
	authorize := e.config.Authorize
	j := newJob(e.budget, catProbe)
	j.start(func() {
		defer func() {
			if v := recover(); v != nil {
				derr = callbackError{name: "Authorize", v: v}
			} else if !returned {
				derr = callbackError{name: "Authorize", v: ErrCallbackExited}
			}
		}()
		derr = authorize(ctx, p)
		returned = true
	})
	if j.wait(ctx) {
		// Not waited for: its answer, when it comes, is ignored.
		return refuse(fmt.Errorf("%w: %w", ErrLateDecision, ctx.Err()))
	}
	if derr != nil {
		return refuse(derr)
	}
	if err := ctx.Err(); err != nil {
		// Allowed after the context ended.
		return refuse(fmt.Errorf("%w: %w", ErrLateDecision, err))
	}
	return nil
}

// Plan returns the probes Scan would consider for target, in the order it
// would run them, and sends nothing: a dry run. It applies the engine's
// selection (Protocols, Exclude, MaxIntrusiveness, LikelyOnly and the
// target's network). Which of them a scan then runs depends on what it
// finds (EarlyStop, StopOnRefused), on Authorize and on the context. The
// probes carry no Scan and no DetectionID. It returns the errors Scan
// returns for an invalid target and when no fingerprinter applies.
func (e *Engine) Plan(target Target) ([]Probe, error) {
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if e == nil {
		return nil, ErrNoFingerprinters
	}
	plan, _ := e.plan(target, false)
	if len(plan) == 0 {
		return nil, ErrNoFingerprinters
	}
	out := make([]Probe, len(plan))
	for i, en := range plan {
		out[i] = e.probe(en.info, target, "", "")
	}
	return out, nil
}

// probe describes one run of a fingerprinter with info against target.
func (e *Engine) probe(info Info, target Target, scan, id string) Probe {
	return Probe{
		Scan: scan, DetectionID: id, Target: target, Protocol: info.Protocol,
		Mode: e.config.Mode, Intrusiveness: info.Intrusiveness,
		MaxIntrusiveness: e.config.MaxIntrusiveness, Description: info.Description,
	}
}
