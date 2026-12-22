# Architecture

How a scan flows from a `Target` to a `Report`, and why the pieces are shaped
the way they are.

## Layers

```
otfp.DefaultEngine()          convenience: registry + engine
        │
core.Engine                   orchestration: planning, ordering, early stop
        │  core.Options (mode, trace, intrusiveness, logger)
core.Fingerprinter            one per protocol (protocols/<name>)
        │  internal/fpx.Builder   evidence → confidence → Result
internal/wire.Session         framed TCP/TLS/UDP I/O, error classification
        │
internal/{iso,mbap,httpx}     shared wire formats (COTP/TPKT, MBAP, HTTP)
```

The library core depends only on the Go standard library. The CLI adds cobra.

## The engine

`Engine.Scan` validates the target, builds a **plan** from the registry, runs
it, sorts the results and picks the best.

- **Planning** keeps only the fingerprinters of the target's transport,
  removes those filtered out by `Protocols`/`Exclude` or above
  `MaxIntrusiveness`, and orders them: those whose well-known ports include
  the target port first (so a scan of `:502` tries Modbus and SunSpec before
  the rest), then the others, each group by `Priority`. `LikelyOnly` keeps
  only the port-matching group.
- **Running** is sequential by default — many field devices accept a single
  TCP connection at a time, so concurrent probes give non-deterministic
  results. `Parallel` with `MaxConcurrency` is available for hosts that
  tolerate it. `MinInterval` paces probe starts to stay under IDS thresholds.
- **Early stop** halts after the first result at or above
  `HighConfidenceThreshold`, except that a *refining* fingerprinter (SunSpec
  refines Modbus) still runs and is preferred as the best match on a tie.
- **Stop on refused** ends a TCP scan when a connection is refused: nothing
  listens on the port, so no other TCP fingerprinter can succeed.
- **Parallel early stop** — each probe has its own context: an early stop
  cancels the probes still running except refinements of the matched
  protocol, and the probes it cancelled are not reported as results.
- **Resilience** — each `Detect` runs under a panic recovery, so one broken
  fingerprinter becomes an error result instead of taking the scan down.
  Each probe runs on a goroutine of the engine's own, which the scan waits
  for, so that `runtime.Goexit` in a fingerprinter or a callback ends that
  probe only.
- **Decision and facts** — `Authorize` is asked for each probe after the
  plan and before the fingerprinter is called, on a goroutine of its own;
  `Observer.OnStart`, the audit gate, follows on the probe's goroutine.
  Both decide, so the probe waits for them. With `OnProbe` set, `Options`
  carries a meter: `Options.Dial` wraps each connection to count its
  octets, and `wire.Session` notes the anomalies it tolerates
  (`Options.Note`).
- **Observation lanes** (`core/lane.go`, since v0.15.0) — every
  observation of an engine goes through a queue: the `OnProbe` facts
  through one of their own (since v0.19.0), and `Observer.OnResult`, the
  engine's log lines and the lines a fingerprinter logs through
  `Options.Logger` (formatted on the fingerprinter's goroutine, then
  queued) through the other. A goroutine of each lane's own delivers its
  observations in order while there are any; adding to a queue never
  waits. Each queue holds `ObservationQueue` observations, that of lines
  and results 1 MiB of log text and 32 MiB of the exchanges of the results
  queued for `Observer.OnResult` and the one being delivered; past that,
  or while the lane's budget is full, an observation is dropped and
  counted. The facts of the audit trail keep a quarter of their queue
  ([OBSERVABILITY.md](OBSERVABILITY.md#security-event-capacity)). A
  delivery that outlasts its bound (the target's per-operation timeout)
  is abandoned and counted, and the lane goes on with a new goroutine.
  `Engine.Flush` waits for what was queued before it. No probe, scan or
  `MaxConcurrency` slot waits for an observation.

- **Waiting for application code** — the engine runs every call of
  application code that decides or probes in a job (`core/abandon.go`)
  and waits for it only until the probe's context ends. That context
  carries the probe's bound (`ProbeTimeout`), whatever the scan's
  context, so every wait is bounded. After that the engine abandons the
  call: the scan goes on or returns, the probe's result is an
  `ErrAbandoned` error (a refusal for a pending decision) unless it was
  settled, and the abandoned goroutine reports nothing more. A budget per
  `Engine`, which outlives every scan, counts the abandoned calls until
  they return, in three categories: probes and decisions, at whose bound
  (`MaxAbandoned`) new probes are refused before any application code
  runs; and facts and other observations, abandoned by their lanes, at
  whose bounds they are dropped. The registry calls each fingerprinter's
  `Info` once, at `Register`, with no lock held, and the engine goes by
  what it returned: neither the goroutine of `Scan` nor the goroutine a
  parallel scan starts for a probe calls application code. A probe runs
  in phases on its goroutine: the decisions, `OnStart` and the
  fingerprinter up to the settled result; whether that result stops the
  scan (`stopAfter`, which calls the methods of its error); and the
  report, which only queues the log line, `OnResult` and the
  `ProbeFinished` fact on their lanes. A `runtime.Goexit` ends the phase it
  happens in, and the probe resumes at the next one from a deferred call,
  so an error method that ends its goroutine changes neither the result
  nor the decision. No lock is held while application code runs.

`best()` chooses the matched result with the highest confidence; among equal
confidences a refining protocol beats the one it refines.

## Fingerprinters

A `Fingerprinter` describes itself with `Info` (protocol, transport,
well-known ports, priority, intrusiveness, what it refines, a one-line probe
description) and implements `Detect`. Detect opens a `wire.Session`, exchanges
the protocol's probes, and scores the replies with an `fpx.Builder`, which
accumulates evidence, the fingerprint signature and the identity, and emits
the `Result`. The contract: a non-nil error means *could not decide*; a reply
that is simply the wrong protocol is a `NoMatch` with a nil error.

## Sessions (`internal/wire`)

A `Session` wraps a TCP, TLS or UDP connection opened by `Options.Dial`: the
caller's `Dialer` (`EngineConfig.Dialer`), or a `net.Dialer` bounded by the
target's timeout when there is none. No fingerprinter dials around it. A
Session provides:

- **Framed reads** — a `Framer` tells a read when a whole protocol frame has
  arrived, so detection does not rely on one `Read` returning a complete
  message; bytes past the frame are kept for the next read.
- **An idle gap** — once a frame has started, the rest must follow within
  max(250 ms, timeout/4) (and the overall deadline), so a peer that sent a
  short reply does not cost the whole timeout.
- **UDP round-trips** with retransmission for lossy datagram protocols, and
  correlation (`RoundTripUDP`): replies that do not answer the request — a
  late answer to an earlier one, a duplicate, another peer's traffic — are
  discarded by invoke ID, sender context or activity UUID instead of being
  taken as the answer, for at most 64 such datagrams per round trip.
- **Error classification** — dial and I/O failures become `TimeoutError`,
  `ConnectionError` or `DetectError`, and `ErrClosed` marks a peer that
  closed without answering.
- **Context cancellation** — a cancelled scan unblocks pending I/O, and
  every operation re-checks the context after arming its own deadline (which
  would otherwise override the past deadline set on cancellation); the
  context's deadline caps every per-operation timeout.
- **Tracing** — every probe/response pair is recorded when `Options.Trace`
  is set, surfacing in `Result.Exchanges`, up to 256 exchanges and 4 MiB per
  session.
- **One owner** — a session belongs to one `Detect` call and one goroutine.
  `Close` releases its hook on the scan's context and may be called twice.

## Shared wire formats

`internal/iso` (TPKT + COTP) is shared by MMS and S7; `internal/mbap` (Modbus
MBAP framing) by Modbus and SunSpec; `internal/httpx` (one HTTP/1.1
request/response over a session) by OCPP, IEEE 2030.5 and OpenADR.
`internal/fpx` holds the scoring helper and the confidence scale.

## Generated data

The EtherNet/IP vendor and device-type name tables
(`protocols/enip/catalog.go`) are generated from the CIP catalogue of the
sibling `go-ethernetip` module by `internal/cmd/gencip` (`make generate`), so
go-otfp stays dependency-free while the names stay accurate.
