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
  fingerprinter becomes an error result instead of taking the scan down. The
  `Observer` and `Logger` receive progress without affecting results; a
  callback of theirs that does not return normally is recovered the same
  way and becomes the error of that probe's result. Each probe runs on a
  goroutine of the engine's own, which the scan waits for, so that
  `runtime.Goexit` in a fingerprinter or a callback ends that probe only.
- **Decision and facts** — `Authorize` is asked for each probe after the
  plan and before the fingerprinter is called, on a goroutine of its own;
  `OnProbe` receives a typed fact at each stage of a probe, on a goroutine of
  its own that the probe waits for until its context ends. With `OnProbe` set, `Options` carries a
  meter: `Options.Dial` wraps each connection to count its octets, and
  `wire.Session` notes the anomalies it tolerates (`Options.Note`).

- **Waiting for application code** — the engine waits for a probe, a
  decision or a fact only until the probe's context ends (`job` in
  `core/abandon.go`). After that it abandons the call: the scan goes on or
  returns, the probe's result is an `ErrAbandoned` error (a refusal for a
  pending decision), and the abandoned goroutine reports nothing more. One
  budget per `Engine`, which outlives every scan, counts the abandoned calls
  until they return; at `MaxAbandoned` the engine refuses new probes before
  any application code runs, and drops facts. The registry keeps each
  fingerprinter's `Info` from `Register`, so no `Info` runs under its lock.
  Whether a probe's result stops the scan (`stopAfter`, which calls the
  methods of its error) is decided on the probe's goroutine, as its last
  step, in sequential and parallel scans: the scan waits for it only until
  the probe's context ends, and no lock is held while it runs.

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
