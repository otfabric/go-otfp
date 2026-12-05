# Observability

go-otfp is silent by default. Four hooks expose what a scan is doing. They
take no part in detection: the `Logger`, `Observer.OnResult` and `OnProbe`
change no result, no early stop and nothing a scan sends, whether they
return, fail or block (since v0.14.0). `Observer.OnStart` is the exception
on purpose: it is an audit gate, and a probe it does not let through is not
sent.

## Logger

`core.Logger` (`Debugf`/`Infof`/`Warnf`/`Errorf`) receives diagnostic output.
Set `EngineConfig.Logger` (or `Options.Logger` for a lone fingerprinter).
`NopLogger()` discards everything; `NewSlogLogger(handler)` adapts a
`log/slog` handler and only formats messages the handler is enabled for. At
debug level the engine logs each probe and its result, and sessions log the
bytes they send and receive. Of the datagrams a UDP round trip discards, the
first four are logged with their bytes and the rest as one count. A `Logger`
is called synchronously, from several goroutines with `Parallel`. It only
observes: a method that panics is recovered and counted
(`Stats().FailedObservations`), and the probe goes on with its result as
without it; so does one that calls `runtime.Goexit` where the engine logs a
result. Inside a fingerprinter the `Logger` is a step of the probe: one
that blocks there holds the probe until its bound, and one that calls
`runtime.Goexit` there ends the probe (LIMITATIONS.md).

```go
cfg := core.DefaultEngineConfig()
cfg.Logger = core.NewSlogLogger(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
```

The `otprobe --debug` flag wires this to stderr and adds a progress observer.

## Observer

`core.Observer` is a scan-progress and audit hook, not a request-latency
metric: `OnStart(protocol, target)` fires before each fingerprinter and
`OnResult(result)` after. Implementations must be non-blocking, and
concurrency-safe when `Parallel` is set. Use it for progress bars, audit
trails or counters.

A callback runs on the goroutine of its probe, with no lock of the engine
held: it may call the engine (`Config`, `Detect`), and it may cancel the
scan's context to end the scan. A slow callback delays its own probe only.
Each probe runs on a goroutine of the engine's own (since v0.11.0), so a
callback, a `Dialer` or a fingerprinter that calls `runtime.Goexit` (a test
helper's `t.FailNow`) ends no other goroutine.

- **`OnStart` is an audit gate, and it fails closed.** When it panics,
  calls `runtime.Goexit`, or outlasts the probe's context or bound, the
  fingerprinter is not run and nothing of the probe is sent, so an audit
  trail that records every probe before it is sent never misses one. The
  probe's result is a `*core.DetectError` of operation `observer` (wrapping
  `core.ErrCallbackExited` for a Goexit, `core.ErrAbandoned` when it was
  abandoned); `OnResult` is not called for it.
- **`OnResult` only observes** (since v0.14.0). It is called once the
  probe's result is settled and the scan has decided whether that result
  stops it. One that panics or calls `runtime.Goexit` is recovered and
  counted (`FailedObservations`); one that blocks is abandoned at the
  probe's context or bound and counted (`AbandonedObservations`). Either way
  the probe's result, the early stop, `Report.Best` and what the scan sends
  are as without it. Before v0.14.0 a failing `OnResult` replaced the
  probe's result with a `*core.DetectError` of operation `observer`.

A probe a decision refuses gets no `OnStart`; its result goes to
`OnResult`.

## Waiting for hooks, and what is abandoned

Since v0.12.0 the engine waits for a hook (`Observer`, `Logger`, `OnProbe`,
`Authorize`, a `Dialer`, a fingerprinter) only until the probe's context
ends, and since v0.14.0 at most the probe's bound (`EngineConfig.ProbeTimeout`,
by default ten times the target's per-operation timeout), whatever the
scan's context; a delivery to `OnProbe` at most one per-operation timeout.
A hook still running then is abandoned: `Scan` and `Detect` return, the
probe's result wraps `core.ErrAbandoned` and the context's error unless it
was already settled, and nothing the hook returns later is reported. The
hook keeps running; the engine counts it until it returns, in one of two
categories, each bounded by `MaxAbandoned` (default 64): probes and
decisions, and observations. `Engine.Stats()` reports:

| Field | Meaning |
|---|---|
| `Abandoned` | calls the engine stopped waiting for that have not returned, both categories; also the calls of a `Dialer` connection's method that a built-in fingerprinter's session makes when the probe's context ends (`Options.AfterFunc`, v0.14.0), while they run |
| `AbandonedObservations` | the part of `Abandoned` that only observes: `OnProbe`, `Observer.OnResult`, the `Logger` (v0.14.0) |
| `RefusedAtCapacity` | probes refused because the probes and decisions of `Abandoned` reached `EngineConfig.MaxAbandoned` (default 64): such a probe calls no hook and its result is a `*core.RefusedError` with `By` `"capacity"`. Abandoned observations never refuse a probe (v0.14.0) |
| `DroppedFacts` | `ProbeFact`s not given to `OnProbe` because the observations were at capacity |
| `RecoveredPanics` | methods of a probe's error that panicked while a scan inspected them; each is also given to `Logger.Errorf` with its stack |
| `ExitedErrorMethods` | methods of a probe's error that called `runtime.Goexit` while a scan inspected them (v0.13.0); the probe's result is kept |
| `FailedObservations` | calls of `Observer.OnResult` or the `Logger` that panicked or called `runtime.Goexit` (v0.14.0); the probe's result is kept |

Facts that follow the end of a scan's context (the abandoned probe's
`ProbeFinished`, the `SkipCancelled` skips) are delivered without being
waited for, so they can reach `OnProbe` after `Scan` returned.

## Probe facts

`EngineConfig.OnProbe func(core.ProbeFact)` receives the facts of every
probe of `Scan` and `Detect` as typed values (since v0.11.0): what an audit
trail or a monitor needs without parsing log lines. It is the place to
record what a scan was allowed to send, what it refused and why.

| `Stage` | When | Fields | What it does not say |
|---|---|---|---|
| `ProbeSkipped` | a fingerprinter of the target's network the scan does not run | `Skip`: `SkipNotSelected` (Protocols, Exclude), `SkipIntrusiveness`, `SkipNotLikely`, `SkipEarlyStop`, `SkipPortRefused`, `SkipCancelled` | nothing was asked or sent |
| `ProbeRefused` | a decision refused the probe (`Authorize`, or `Detect` above `MaxIntrusiveness`) | `Err`: the `*core.RefusedError` | nothing was sent |
| `ProbeStarted` | the probe was allowed and is handed to the fingerprinter | — | that anything was sent |
| `ProbeFinished` | the engine settled the result, after `Observer.OnResult` | `Err` (the result's error), `Matched`, `Confidence`, `Duration`, `Counts` | that the device received or acted on anything |
| `ProbeWithdrawn` | after `ProbeFinished` in a parallel scan, when an early stop cancelled the probe: its result is not in the `Report` | — | — |

A probe's facts are `ProbeSkipped`, or `ProbeRefused`, or `ProbeStarted`
and `ProbeFinished` (`ProbeFinished` alone when `OnStart` did not return
normally); `ProbeWithdrawn` may follow.

- **Keys.** `Scan` identifies one `Scan` or `Detect` call: the same in every
  fact and in every `core.Probe` that `Authorize` sees for it.
  `DetectionID` identifies the attempt: the same in its facts, its
  `core.Probe` and its `Result.DetectionID` (empty for `ProbeSkipped`).
  Both are random, 16 hexadecimal digits, and live as long as the
  application keeps them. `Target` and `Protocol` are the probe's. None of
  them belongs in a metric label.
- **Counts** (`core.ProbeCounts`), on `ProbeFinished`, are counted on every
  connection the fingerprinter opened through `Options.Dial` (all of the
  built-in fingerprinters' connections): `Connections` the dialer opened,
  octets `Written` (accepted by the operating system, not known to be
  received) and `Read`, TLS records included; and the anomalies of the
  responses: `Discarded` datagrams that were not the answer, `StrayLimit`
  (a UDP round trip ended after 64 of them), `ReadLimit` (a read stopped at
  its bound inside a frame, or a datagram filled its buffer) and
  `TraceLimit` (exchanges left out of a full trace). A response that is not
  the protocol is the result itself (no match, `InvalidResponseError`). A
  fingerprinter of your own notes anomalies with `Options.Note`.
- **Delivery.** Synchronous: each fact on a goroutine of its own, which the
  probe waits for until its context ends or one per-operation timeout
  passes; with `Parallel` from several probes at once. It must not block.
  The engine owns no queue. A call it stopped waiting for counts in the
  observations' budget (`AbandonedObservations`); at that budget's bound
  facts are dropped and counted (`DroppedFacts`), and no probe is refused.
- **It cannot change an outcome.** A fact is a copy; `Target.TLS` and `Err`
  are shared. A panic or `runtime.Goexit` in `OnProbe` is ignored, and one
  that blocks is abandoned: the probe goes on as it would without it. Only
  the end of the probe's context while `ProbeStarted` is delivered stops
  the probe before its fingerprinter, as the end of the context does
  anyway.
- **Cost.** Unset, `OnProbe` costs nothing: the engine's own path makes the
  allocations it makes without it (`TestUnsetPathAllocationBudget`: 8 for a
  `Detect`, 14 for a `Scan` of one probe with go1.27.4 and go1.26.11;
  v0.10.0 made 2 and 10, v0.11.0 to v0.13.1 4 and 12: the goroutine each
  probe runs on, and since v0.14.0 the probe's bound). Set, it
  counts each connection's octets with one atomic addition per read or
  write.

`Observer` stays for progress and audit lines; `OnProbe` adds the stages
`Observer` does not see (skipped, refused, withdrawn) and the counts.

## Tracing

Set `EngineConfig.Trace` (or `Options.Trace`, or `otprobe --trace`) to record
every probe and response as `core.Exchange{Label, Probe, Response}` on each
`Result`. Tracing is how the fingerprinters were validated against the
reference servers, and it is the first tool for diagnosing why a device was
or was not detected.

A trace is bounded: per connection of a fingerprinter at most 256 exchanges
and 4 MiB of probes and responses. What does not fit is counted, and the
trace then ends with one entry without bytes whose label says how many
exchanges and octets were left out.

## Result as a record

Every `Result` is self-describing for offline analysis: a unique
`DetectionID`, a `Timestamp`, the `Duration`, the ordered `Evidence`, the
stable `Fingerprint` signature and, in identify mode, the `Identity`. The
`otprobe --format json` output serialises all of it (add `--trace` for the
raw bytes), ready for a SIEM or an asset-inventory pipeline.
