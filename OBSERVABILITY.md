# Observability

go-otfp is silent by default. Five hooks expose what a scan is doing, and
each has one purpose:

| Purpose | Hook | Waited for |
|---|---|---|
| Progress bars, debug output, metrics, an audit trail of what happened | `EngineConfig.OnProbe` (`ProbeStarted`, `ProbeFinished`, …) | no: the lane of facts |
| Each probe's result as the scan reports it | `Observer.OnResult` | no: the observation lane |
| Diagnostic lines | `EngineConfig.Logger` | no: the observation lane |
| An audit trail that must record each probe before anything of it is sent | `Observer.OnStart`, the audit gate | yes: it decides |
| Whether a probe may be sent at all | `EngineConfig.Authorize` | yes: it decides (SECURITY.md) |

The observers (`OnProbe`, `OnResult`, the `Logger`) take no part in
detection: they change no result, no early stop, no probe a scan sends and
no other target's probes, whether they return, fail or block (since
v0.15.0; v0.14.0 claimed it, see RELEASE.md). `Observer.OnStart` is the
exception on purpose: it is a gate, and a probe it does not let through is
not sent. An `OnStart` used for progress output is a gate all the same:
use `OnProbe` for that.

## The observation lanes

Each `Engine` delivers its observations on two lanes of its own: the
`OnProbe` facts on one, and the `OnResult` calls and log lines, those a
fingerprinter logs included, on the other (two since v0.19.0; one held
them all since v0.15.0). A lane is a queue, in the order its observations
happened, and one goroutine that delivers them one at a time while there
are any. The two run at the same time: `OnProbe` can overlap `OnResult`
and the `Logger`, and there is no order between them. No probe, scan or `MaxConcurrency` slot waits for it, so observations can arrive
after `Scan` or `Detect` returned. `Engine.Flush(ctx)` waits until the
observations queued before it were delivered, abandoned or dropped; call
it before exiting, as `examples/observe` does. Do not
call it from an observation: it would wait for that observation's own
bound.

- **Bounded.** Each lane holds `core.ObservationQueue` (1024)
  observations, and the lane of lines and results at most 1 MiB of log
  text (since v0.16.0) and at most
  32 MiB of exchanges (`Result.Exchanges`, with `Trace`) in the results it
  holds for `Observer.OnResult`, the one being delivered included (since
  v0.18.0). Past any of these an observation is dropped and counted. A
  delivery the lane abandoned keeps its result until it returns, outside
  these bounds; at most `MaxAbandoned` deliveries are abandoned. The
  engine's log line about a result keeps only what `Result.String` shows:
  none of the result's exchanges, evidence or fingerprint.
- **Each delivery has a bound**: the target's per-operation timeout
  (`Target.EffectiveTimeout`), and no longer than the probe's bound
  (`ProbeTimeout`). A delivery still running then is abandoned: it keeps
  running and counts in `AbandonedObservations` until it returns, and the
  lane goes on with a new goroutine, so later deliveries can overlap it.
  While `MaxAbandoned` deliveries of a lane are abandoned, it starts no new
  goroutine: its waiting observations and the new ones are dropped and
  counted until one returns. The other lane's count is its own.
- **Failures are counted.** A delivery that panics is recovered, one that
  calls `runtime.Goexit` ends only the lane's goroutine; both count in
  `FailedObservations`, and the lane goes on. Values of the application
  that a line shows and that are rendered on the lane, such as the panic
  value of an error method, are rendered inside this containment.
- **Dropped, not waited for.** A fact dropped counts in `DroppedFacts`, a
  log line or an `OnResult` call in `DroppedObservations`. Nothing is
  refused for an observation, and no observation uses the probes' budget.

### Security-event capacity

The facts are the security-relevant observations of a scan (OBS-R03 of
otfabric/engineering): what it was allowed to send, what a decision
refused, and what it sent.

- **Admission.** No log line and no `OnResult` call takes room or budget of
  the facts' lane. Within it, the facts that decide nothing
  (`ProbeWithdrawn`, and `ProbeSkipped` for any reason but
  `SkipIntrusiveness`) are admitted while more than a quarter of the lane
  (256 of 1024) is free. The other facts, the audit trail, may fill it.
- **Saturation.** Only an `OnProbe` that does not keep up loses a fact of
  the audit trail. The loss counts in `DroppedSecurityFacts`, which moves
  for nothing else, and in `DroppedFacts`, the total. A flood of facts
  holds at most 1024 of them and `MaxAbandoned` goroutines, and no probe
  waits.
- **Delivery.** In order, one at a time; a `Logger` or an `OnResult` that
  blocks delays none.
- **Shutdown.** An engine has none; `Engine.Flush(ctx)` waits for both
  lanes, the facts first, until `ctx` ends.

A trail that must not lose a probe belongs in `Observer.OnStart`, which the
probe waits for.

## Logger

`core.Logger` (`Debugf`/`Infof`/`Warnf`/`Errorf`) receives diagnostic output.
Set `EngineConfig.Logger` (or `Options.Logger` for a lone fingerprinter).
`NopLogger()` discards everything; `NewSlogLogger(handler)` adapts a
`log/slog` handler and only formats messages the handler is enabled for.
It keeps which levels those are, asking the handler when it is made and
again with each message it writes, so that under the engine a
fingerprinter's line at a disabled level is neither formatted nor queued
(since v0.16.0). A change of the handler's level takes effect from the
next probe on: the engine's line about each probe's result renews the
check. At
debug level the engine logs each probe's result, and sessions log the
bytes they send and receive: at most the first 256 octets of each probe
and response, and the length of a longer one (since v0.16.0). Of the
datagrams a UDP round trip discards, the first four are logged with their
bytes and the rest as one count.

The engine's `Logger` is called on the observation lane, one call at a
time. A fingerprinter run by the engine logs through `Options.Logger`,
which formats the line on the fingerprinter's goroutine (so a buffer it
logs can be reused at once) and queues it: the application's `Logger`
receives such a line as `Debugf("%s", line)` (since v0.15.0). The engine's
own result line keeps its format and arguments. A fingerprinter called
without the engine (`fp.Detect` with `Options.Logger` set) calls that
`Logger` directly, on its own goroutine.

```go
cfg := core.DefaultEngineConfig()
cfg.Logger = core.NewSlogLogger(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
```

The `otprobe --debug` flag wires this to stderr and adds progress lines.

## Observer

`core.Observer` has two methods with different purposes.

- **`OnStart(protocol, target)` is the audit gate** (since v0.15.0 only
  that). It is called on the probe's goroutine before the fingerprinter,
  and the probe waits for it, because it decides. It fails closed: when it
  panics, calls `runtime.Goexit`, or has not returned when the probe's
  context ends or its bound passes, the fingerprinter is not run and
  nothing of the probe is sent, so an audit trail that records every probe
  before it is sent never misses one. The probe's result is a
  `*core.DetectError` of operation `observer` (wrapping
  `core.ErrCallbackExited` for a Goexit, `core.ErrAbandoned` when it was
  abandoned), the probe is counted (`FailedGates`), and an `OnStart` still
  running counts against `MaxAbandoned` like a probe. `OnResult` is not
  called after a Goexit in it.
- **`OnResult(result)` only observes.** It is queued once the probe's
  result is settled and the scan has decided whether that result stops
  it, and called on the observation lane. It changes neither, nor the
  probes the scan sends. Before v0.14.0 a failing `OnResult` replaced the
  probe's result with a `*core.DetectError` of operation `observer`; in
  v0.14.0 one that blocked still held its probe and the scan.

Implementations must be safe for concurrent use: `OnStart` is called from
several probes at once with `Parallel`, and `OnResult` may overlap an
abandoned call. A callback runs with no lock of the engine held: it may
call the engine (`Config`, `Detect`), and it may cancel the scan's
context to end the scan. Since `OnResult` is not waited for, a
cancellation from it ends the scan at the next point the scan checks its
context, not necessarily before the next probe. Each probe runs on a
goroutine of the engine's own (since v0.11.0), so a callback, a `Dialer`
or a fingerprinter that calls `runtime.Goexit` (a test helper's
`t.FailNow`) ends no other goroutine.

A probe a decision refuses gets no `OnStart`; its result goes to
`OnResult`.

## Waiting for application code, and what is abandoned

The engine waits for the application code of a probe (`Authorize`,
`OnStart`, a `Dialer`, a fingerprinter, the methods of its error) only
until the probe's context ends (since v0.12.0), and at most the probe's
bound (`EngineConfig.ProbeTimeout`, by default ten times the target's
per-operation timeout) whatever the scan's context (since v0.14.0). It
waits for no observation (since v0.15.0). A call still running then is
abandoned: `Scan` and `Detect` return, the probe's result wraps
`core.ErrAbandoned` and the context's error unless it was already settled,
and nothing the call returns later is reported. The call keeps running;
the engine counts it until it returns, in one of three categories, each
bounded by `MaxAbandoned` (default 64): probes and decisions, `OnProbe`
facts (since v0.19.0), and the other observations. `Engine.Stats()` reports:

| Field | Meaning |
|---|---|
| `Abandoned` | calls the engine stopped waiting for that have not returned, both categories; also the calls of a `Dialer` connection's method that a built-in fingerprinter's session makes when the probe's context ends (`Options.AfterFunc`, v0.14.0), while they run |
| `AbandonedObservations` | the part of `Abandoned` that only observes: deliveries of `OnProbe`, `Observer.OnResult` and the `Logger` that outlasted their bound (v0.14.0) |
| `AbandonedFacts` | the part of `AbandonedObservations` that are deliveries of `OnProbe` (v0.19.0) |
| `AbandonedTotal`, `AbandonedObservationsTotal` | every call that ever counted in `Abandoned` and `AbandonedObservations`, the session hook's included; they only grow, so a call abandoned and returned between two polls is still seen (v0.17.0) |
| `RefusedAtCapacity` | probes refused because the probes and decisions of `Abandoned` reached `EngineConfig.MaxAbandoned` (default 64): such a probe calls no hook and its result is a `*core.RefusedError` with `By` `"capacity"`. Observations never refuse a probe |
| `DroppedFacts` | `ProbeFact`s not given to `OnProbe`: their lane was full, or their budget |
| `DroppedSecurityFacts` | the part of `DroppedFacts` that belongs to the audit trail ([Security-event capacity](#security-event-capacity)) (v0.19.0) |
| `DroppedObservations` | log lines and `Observer.OnResult` calls dropped because their lane or budget was full, or past the lane's bound of log text (v0.16.0) or of exchanges (v0.18.0) (v0.15.0) |
| `RecoveredPanics` | methods of a probe's error that panicked while a scan inspected them; each is also given to `Logger.Errorf` with its stack, on the lane |
| `ExitedErrorMethods` | methods of a probe's error that called `runtime.Goexit` while a scan inspected them (v0.13.0); the probe's result is kept |
| `FailedObservations` | deliveries of `OnProbe`, `Observer.OnResult` or the `Logger` that panicked or called `runtime.Goexit` (v0.14.0; `OnProbe` since v0.15.0); the probe's result is kept |
| `FailedGates` | probes not sent because `Observer.OnStart` panicked, called `runtime.Goexit` or had not returned at the probe's context or bound (v0.15.0) |

## Probe facts

`EngineConfig.OnProbe func(core.ProbeFact)` receives the facts of every
probe of `Scan` and `Detect` as typed values (since v0.11.0): what a
progress display, a monitor or an audit trail of what happened needs
without parsing log lines. It is the place to record what a scan was
allowed to send, what it refused and why.

| `Stage` | When | Fields | What it does not say |
|---|---|---|---|
| `ProbeSkipped` | a fingerprinter of the target's network the scan does not run | `Skip`: `SkipNotSelected` (Protocols, Exclude), `SkipIntrusiveness`, `SkipNotLikely`, `SkipEarlyStop`, `SkipPortRefused`, `SkipCancelled` | nothing was asked or sent |
| `ProbeRefused` | a decision refused the probe (`Authorize`, or `Detect` above `MaxIntrusiveness`) | `Err`: the `*core.RefusedError` | nothing was sent |
| `ProbeStarted` | the gate let the probe through and it is handed to the fingerprinter | — | that anything was sent |
| `ProbeFinished` | the engine settled the result; before or after `Observer.OnResult` | `Err` (the result's error), `Matched`, `Confidence`, `Duration`, `Counts` | that the device received or acted on anything |
| `ProbeWithdrawn` | after `ProbeFinished` in a parallel scan, when an early stop cancelled the probe: its result is not in the `Report` | — | — |

A probe's facts are `ProbeSkipped`, or `ProbeRefused`, or `ProbeStarted`
and `ProbeFinished` (`ProbeFinished` alone when `OnStart` did not let the
probe through); `ProbeWithdrawn` may follow.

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
- **Delivery.** On the lane of facts, in order, one at a time; no probe
  waits for it (since v0.15.0; before, each probe waited for its facts up
  to one per-operation timeout). Facts may arrive after `Scan` returned;
  `Engine.Flush` waits for them.
- **It cannot change an outcome.** A fact is a copy; `Target.TLS` and `Err`
  are shared. One that panics, calls `runtime.Goexit` or blocks changes no
  result, no early stop, no probe sent and no other target's probes; it is
  counted. Before v0.15.0 the end of the probe's context while
  `ProbeStarted` was delivered stopped the probe, and a delivery that
  blocked under a deadline cost later probes their time.
- **Cost.** Unset, `OnProbe` costs nothing: the engine's own path makes the
  allocations it makes without it (`TestUnsetPathAllocationBudget`: 8 for a
  `Detect`, 14 for a `Scan` of one probe with go1.27.4 and go1.26.11;
  v0.10.0 made 2 and 10, v0.11.0 to v0.13.1 4 and 12: the goroutine each
  probe runs on, and since v0.14.0 the probe's bound). Set, it
  counts each connection's octets with one atomic addition per read or
  write, and each fact is one queued delivery.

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

The results a `Scan` or `Detect` returns carry their whole trace. An
`Observer.OnResult` gets a traced result while the observation lane holds
less than 32 MiB of exchanges for it; past that, the call is dropped and
counted in `DroppedObservations` (since v0.18.0). Keep `OnResult` fast, or
read traces from the returned results, when every traced result must
reach the observer.

## Result as a record

Every `Result` is self-describing for offline analysis: a unique
`DetectionID`, a `Timestamp`, the `Duration`, the ordered `Evidence`, the
stable `Fingerprint` signature and, in identify mode, the `Identity`. The
`otprobe --format json` output serialises all of it (add `--trace` for the
raw bytes), ready for a SIEM or an asset-inventory pipeline.
