# go-otfp Releases

> **Stability:** `v0.x` is pre-1.0. Public APIs may change between minor
> tags; pin versions and read these notes before upgrading.

## v0.19.1

**Date:** 2026-12-22
**Previous release:** v0.19.0

`otprobe` is built on go-otfp v0.19.0 (was v0.18.0). The library is unchanged.

The otprobe binaries attached to the v0.19.0 release were built on go-otfp v0.18.0; those of v0.19.1 are built on v0.19.0.

### Changed

- `otprobe`: requires go-otfp v0.19.0. The refusals and other probe facts of a scan no longer wait behind its log lines.

---

## v0.19.0

**Date:** 2026-12-22
**Previous release:** v0.18.1

The probe facts (`EngineConfig.OnProbe`) have a lane and a budget of their own, so a `Logger` or an `Observer.OnResult` that blocks, or a flood of log lines, no longer delays or drops a refusal. The repository moves to otfabric/engineering policy 1.11, whose new rule OBS-R03 (security-event capacity) asks for it.

### Breaking

- **`OnProbe` can run at the same time as `Observer.OnResult` and the `Logger`, and there is no order between them.** Before: one lane delivered all three, one call at a time, in the order they happened. Now: the facts have a lane of their own. Who notices: programs whose `OnProbe` shares unsynchronized state, such as an `io.Writer`, with the `Logger` or `OnResult`, and programs that rely on `OnResult` coming before `ProbeFinished`. Migration: guard what they share with a mutex; join a result and its facts by `DetectionID`. The facts keep their order among themselves, and so do results and log lines.
- **`MaxAbandoned` bounds the abandoned `OnProbe` calls apart from those of `OnResult` and the `Logger`.** Before: one budget for the three. Now: each has `MaxAbandoned`, so `EngineStats.AbandonedObservations`, still the sum, can reach twice that. Who notices: monitoring that compares it with `MaxAbandoned`. Migration: read `AbandonedFacts` too.
- **Facts that decide nothing are dropped earlier.** Before: any fact was queued while the lane had room. Now: `ProbeWithdrawn`, and `ProbeSkipped` for any reason but `SkipIntrusiveness`, are dropped and counted once 768 of the lane's 1024 places are taken. Who notices: an `OnProbe` that falls that far behind.

### Added

- `EngineStats.DroppedSecurityFacts`: the facts of the audit trail (allowed, refused, finished) that were lost, the part of `DroppedFacts` that matters to an audit. `EngineStats.AbandonedFacts`: the abandoned `OnProbe` calls.

### Fixed

- A `Logger` or `OnResult` that did not return kept every fact waiting for the target's timeout per call, and after `MaxAbandoned` such calls the engine dropped every fact, refusals included, with no count that told a lost refusal from a lost skip. `TestBlockedLoggerDoesNotHoldRefusals`.
- `otprobe --debug` writes its lines through a lock, for the first change above.

### Documentation

- OBSERVABILITY.md (The observation lanes, Security-event capacity), API.md, ARCHITECTURE.md, LIMITATIONS.md, README.md, TESTING.md (OBS-R03 tests); docs/api regenerated.

---

## v0.18.1

**Date:** 2026-12-05
**Previous release:** v0.18.0

`otprobe` is built on go-otfp v0.18.0 (was v0.17.0). The library is unchanged.

The otprobe binaries attached to the v0.18.0 release were built on go-otfp v0.17.0; those of v0.18.1 are built on v0.18.0.

### Changed

- `otprobe`: requires go-otfp v0.18.0. For `otprobe` users nothing visible changes. `otprobe` sets no `Observer`, and `--trace` prints the traces of the results the scan returns, which are unchanged. Under `--debug`, the engine's line about each result no longer holds the result's exchanges while it waits for the handler; the text of the line is unchanged.

---

## v0.18.0

**Date:** 2026-12-05
**Previous release:** v0.17.1

The observation lane now bounds the exchanges it holds in the results waiting for `Observer.OnResult`, and the engine's log line about a result no longer holds the result itself. An `Authorize` call abandoned at the probe's bound counts once in the totals. No exported identifier is added, removed or changed. `otprobe` is unchanged here and moves to this release in a release of its own.

### Breaking

- **`Observer.OnResult` calls past 32 MiB of exchanges are dropped.**
  - Before: the lane held up to `ObservationQueue` (1024) results for `OnResult`, each with its exchanges (`EngineConfig.Trace`: up to 4 MiB per connection of a fingerprinter), bounded by their number only.
  - Now: the octets of the exchanges (`Probe` and `Response` of each `Result.Exchanges` entry) of the results waiting for `OnResult`, and of the one being delivered, count against a bound of 32 MiB. A result past it is not given to `OnResult` and is counted in `EngineStats.DroppedObservations`, as past `ObservationQueue`. A delivery the lane abandons at its bound stops counting there and counts in `AbandonedObservations`, at most `MaxAbandoned` of them.
  - Who notices: applications that set `Trace` and an `Observer` whose `OnResult` falls behind the scans by more than 32 MiB of exchanges. The results `Scan` and `Detect` return keep their traces. Without `Trace`, and with fingerprinters that return no exchanges, nothing changes.

### Changed

- **The engine's log line about a result holds only what it shows.** The line queued for the `Logger` keeps the fields `Result.String` reads, and none of the result's exchanges, evidence or fingerprint. The text of the line is unchanged.

### Fixed

- **An abandoned `Authorize` call counted twice in `AbandonedTotal`.** When `Authorize` had not returned at the probe's bound, the engine abandoned both the call and the probe's goroutine, which was only waiting for the call. In most runs both were counted: `AbandonedTotal` rose by 2 for one call, and for an instant `Abandoned` held two units of `MaxAbandoned`. The probe's goroutine now counts nothing while it waits for `Authorize`, so the call counts once. If that goroutine goes on to run application code after its abandon, it counts from then on. Before v0.17.0 the extra unit only showed in the gauge, for an instant; v0.17.0's total kept it.

### Documentation

- API.md, ARCHITECTURE.md, LIMITATIONS.md (observations dropped), OBSERVABILITY.md (the lane's bounds, tracing, the counters table), TESTING.md (C6, C11), and the godoc of `ObservationQueue`, `EngineConfig.Trace` and `EngineStats.DroppedObservations`.

### Tests

- `core/exchanges_test.go` (testing/synctest). Each test fails on v0.17.1:
  - `TestQueuedResultsHoldBoundedExchanges`: `ObservationQueue` + `MaxAbandoned` (1088) probes, each with a 1 MiB response and `Trace` on, while `OnResult` or the engine's `Logger` line is held, the first 63 deliveries abandoned. The lane holds at most 32 MiB of exchanges plus one result per abandoned delivery, at most 4 MiB each. The results past the bound are dropped and counted, and the `Logger` line holds none of the exchanges. On v0.17.1 the lane held all 1088 results for `OnResult` and dropped none.
  - `TestAnAbandonedAuthorizeCountsOnce`: eight `Authorize` calls abandoned at the probe's bound give `Abandoned` and `AbandonedTotal` 8, and `AbandonedTotal` 8 once they have returned. On v0.17.1, `AbandonedTotal` was 16.
- `core`:
  - `TestObservationLane` (exchange bound): the exchanges of the delivery running and of those queued count, a delivery past the bound is dropped, and those that end, are abandoned or are dropped stop counting.
  - `TestAJobAbandonedInALibraryWait`: a job abandoned while it waits for another job counts nothing, and counts once from the step of application code it goes on to.

### Consumers

- `otprobe` (cmd/otprobe, go-otfp v0.17.0) is unchanged here and moves to v0.18.0 in a release of its own. It sets no `Observer`: `--trace` reads the traces from the results the scan returns, which are unchanged. No other module in the organisation depends on go-otfp.

---

## v0.17.1

**Date:** 2026-12-05
**Previous release:** v0.17.0

`otprobe` is built on go-otfp v0.17.0 (was v0.16.0). The library is unchanged.

The otprobe binaries attached to the v0.17.0 release were built on go-otfp v0.16.0; those of v0.17.1 are built on v0.17.0.

### Changed

- `otprobe`: requires go-otfp v0.17.0. For `otprobe` users nothing visible changes: its fingerprinters are the built-in ones, and their errors do not panic. Under `--debug`, a method of a probe's error that panics with a value whose own `Error` panics no longer ends the process.

### Tests

- `cmd/otprobe`: `TestDebugSurvivesAPanicValueWhoseErrorPanics` (in a child process). It runs the `--debug` engine configuration with a fingerprinter whose error's `As` panics with a value whose `Error` panics. The process survives and the panic is counted. It fails on v0.17.0, with go-otfp v0.16.0 (`fatal error: panic while printing panic value`).

---

## v0.17.0

**Date:** 2026-12-05
**Previous release:** v0.16.1

`EngineStats` gains cumulative totals of abandoned calls, so a call that was abandoned and then returned between two polls of `Stats` is still seen. A panic value whose own `Error` panics no longer ends the process. The changes are additive: no exported identifier is removed or changed. `otprobe` is unchanged here and moves to this release in a release of its own.

### Added

- `core.EngineStats.AbandonedTotal`: every call that ever counted in `Abandoned`, in both categories, the session hook's calls (`Options.AfterFunc`) included. It only grows.
- `core.EngineStats.AbandonedObservationsTotal`: the part of `AbandonedTotal` that counted in `AbandonedObservations`.

### Fixed

- **A panic value whose `Error` panics ended the process.** When a method of a probe's error panicked while a scan inspected it (`StopOnRefused`), v0.15.0 and v0.16.0 rendered the panic value for the `Logger` on the probe's goroutine, inside the recovery. A value whose own `Error` method panicked then ended the process whenever a `Logger` was set, `NopLogger()` included. The value is now rendered when the line is delivered on the observation lane, inside its containment: a second panic there is counted (`FailedObservations`), and the scan and the process go on. v0.14.1 did not have this defect.
- **An abandoned call left no trace once it returned.** `Abandoned` and `AbandonedObservations` are gauges: they fall back when the call returns, so a poll of `Stats` after that saw nothing. See Added.

### Correction to v0.15.0 and v0.16.0

The documentation of v0.15.0 and v0.16.0 claimed more than the code did:

- TESTING.md (C10) and the godoc of the engine's error inspection said that a method of a probe's error that panics never ends the process. That was false for a panic value whose own `Error` panics while a `Logger` is set. Since v0.17.0 it holds.
- TESTING.md (C11) relied on the `Abandoned` gauge alone to show that abandoned execution keeps its account. It now also cites the cumulative totals.

### Documentation

- API.md, OBSERVABILITY.md (the counters table, containment on the lane), LIMITATIONS.md (no drain), TESTING.md (C10, C11), and the godoc of `EngineStats` and the engine's error inspection.

### Tests

- `core/totals_test.go` (testing/synctest, or a child process). The first two tests fail on v0.16.1:
  - `TestAbandonedHasACumulativeTotal`: a fingerprinter, an `OnResult` and an `OnProbe` fact, each abandoned and then released, leave `Abandoned` 0 and `AbandonedTotal` 1 (`AbandonedObservationsTotal` 1 for the observations).
  - `TestPanicValueOfAnErrorMethodIsContained`: an error method that panics with a value whose `Error` panics, without and with a `Logger`, in a child process. The process survives, and the panic is counted.
  - `TestLaneSurvivesFailingDeliveries`: each kind of observation that panics or calls `runtime.Goexit` is counted, and the lane delivers what follows in order.
  - `TestFlushFromAnObservationIsBounded`: `Flush` called from an observation returns at that delivery's bound.
- `TestTheCancellationHookIsCounted` asserts the totals: the abandoned probe and the session hook.

### Consumers

- `otprobe` (cmd/otprobe) is unchanged here and moves to v0.17.0 in a release of its own. No other module in the organisation depends on go-otfp.

---

## v0.16.1

**Date:** 2026-12-05
**Previous release:** v0.16.0

`otprobe` is built on go-otfp v0.16.0 (was v0.15.0). The library is unchanged.

The otprobe binaries attached to the v0.15.1 and v0.16.0 releases were built on go-otfp v0.15.0; those of v0.16.1 are built on v0.16.0.

### Changed

- `otprobe`: requires go-otfp v0.16.0. For `otprobe` users:
  - **`--debug` shows at most 256 octets of each probe and response.** A line of the library's debug log shows the first 256 octets of a probe or a response in hexadecimal and the length of a longer one. Before, it showed all of them. Its handler is at debug level, so every line is still written.

### Documentation

- `cmd/otprobe/docs/cli.md`: what a `--debug` line shows of a probe and a response.

### Tests

- `cmd/otprobe`: `TestDebugShowsAtMost256OctetsOfAResponse`: an OPC UA server that answers with 1016 octets gives a `--debug` line with the first 256 and the length, and no line longer than 2048 octets. It fails on v0.15.1 (a line of 3321 octets).

---

## v0.16.0

**Date:** 2026-12-05
**Previous release:** v0.15.1

The text of the engine's log lines is now bounded. A session's line shows at most 256 octets of a probe or a response. A line that a fingerprinter logs is cut to 4096 octets. The observation lane holds at most 1 MiB of log text. A `NewSlogLogger` again formats only the lines its handler is enabled for, also where a fingerprinter logs. No exported identifier is removed or changed. `otprobe` is unchanged here and moves to this release in a release of its own.

### Changed

- **Session lines show at most 256 octets of each side.** `wire.Session.Record`, which every built-in fingerprinter calls for each exchange, logs at most the first 256 octets of the probe and of the response in hexadecimal, and the length of a longer one. Before, it logged all of them. The exchange trace (`Trace`) is unchanged and keeps the octets within its own bounds.
- **A fingerprinter's line is cut to 4096 octets.** `Options.Logger`, under the engine, cuts a longer line at a character boundary and appends its length.
- **The observation lane holds at most 1 MiB of log text.** A line that would take the queued text past that is dropped and counted (`EngineStats.DroppedObservations`), as past `ObservationQueue`.
- **`NewSlogLogger` keeps its handler's levels.** It asks the handler which of its four levels are enabled (`Handler.Enabled`) when it is made, on the caller's goroutine, and again with each message it writes. Under the engine, a line that a fingerprinter logs at a level the handler was not enabled for at the last check is neither formatted nor queued. A change of the handler's level takes effect from the next probe on: the engine's line about each probe's result renews the check. Loggers of other types are unchanged.

### Correction to v0.15.0

- The godoc of `NewSlogLogger` and OBSERVABILITY.md said that messages are formatted only when the handler is enabled for their level. Under the engine, v0.15.0 formatted every line a fingerprinter logged. Since v0.16.0 it holds.

### Documentation

- API.md, OBSERVABILITY.md (the lane's bounds, session lines, `NewSlogLogger`), LIMITATIONS.md (formatting of a fingerprinter's lines), and the godoc of `Logger`, `ObservationQueue`, `NewSlogLogger` and `wire.Session.Record`.

### Tests

- `core/loglines_test.go` (testing/synctest). Each test fails on v0.15.1:
  - `TestDisabledLevelIsNotFormatted`: a fingerprinter's Debug line with the handler at Info is not formatted.
  - `TestSlogLevelChangeTakesEffect`: lowering and raising the handler's level take effect from the next probe on.
  - `TestLoggedTextIsBounded`: sixteen probes, each recording a 1 MiB response and logging a 2 MiB line of their own while the `Logger` is held, deliver lines of at most 8 KiB and less than 1 MiB in all.
- `core`:
  - `TestObservationLane` (text bound): a line past the lane's text bound is dropped and counted, and the text taken for delivery no longer counts.
  - `TestClip`.
- `internal/wire`: `TestLoggedOctetsAreBounded`.

### Consumers

- `otprobe` (cmd/otprobe, go-otfp v0.15.0) is unchanged here and moves to v0.16.0 in a release of its own. Its `--debug` handler is at debug level, so every line is still written, with at most 256 octets of each probe and response. No other module in the organisation depends on go-otfp.

---

## v0.15.1

**Date:** 2026-12-05
**Previous release:** v0.15.0

`otprobe` is built on go-otfp v0.15.0 (was v0.14.0). The library is unchanged.

### Changed

- `otprobe`: requires go-otfp v0.15.0. For `otprobe` users:
  - **`--debug` lines only observe.** The start and result lines are now written from the library's probe facts (`OnProbe`), not from `Observer.OnStart` and `OnResult`. Before, the start line was the library's audit gate. A start line that failed stopped its probe and gave exit `10`, and one that blocked held the probe until its bound. Now no probe waits for a `--debug` line or a log line, and one that fails changes no result. The result line now gives the probe's state, its duration and the octets it sent and received.
  - **`--debug` lines are written before the result.** `otprobe` waits at most two seconds for the lines still queued when the scans end. A line that is not written by then is left out.
  - **Exit `10`** no longer covers a failing `--debug` start line: `otprobe` sets no `Observer`.

### Tests

- `cmd/otprobe`:
  - `TestDebugLinesOnlyObserve`: a `--debug` start line that fails leaves the match and exit `0`, and the lines reach stderr before `otprobe` returns. It fails on v0.14.1 (exit `10`).
  - `TestAFailingObserverKeepsTheOutcome` waits for the engine's observations (`Engine.Flush`) before it reads the counters.
  - The `--debug` terminal-text test covers the new lines.

---

## v0.15.0

**Date:** 2026-12-05
**Previous release:** v0.14.1

No probe or scan waits for an observer any more. `OnProbe` facts, `Observer.OnResult` and every `Logger` line, those a fingerprinter logs included, go through one bounded observation lane per engine. A full lane drops and counts. `Observer.OnStart` is now only the audit gate (otfabric/engineering policy 1.10, CONC-R01 and CONC-R02; ADR-0021 Decisions 3 and 4). This corrects v0.14.0, whose notes claimed more than the code did (see Correction to v0.14.0). No exported identifier is removed or changed; the additions are listed below. `otprobe` is unchanged and still built on go-otfp v0.14.0; it moves to this release in a release of its own.

### Breaking

- **Observations are not waited for.** `OnProbe`, `Observer.OnResult` and the `Logger` are called on a goroutine of the engine's observation lane, one at a time, in the order they happened. Before, the probe called them or waited for them. They can now arrive after `Scan` or `Detect` returned. Call `Engine.Flush(ctx)` before exiting, or before reading what an observer collected. A delivery still running after the target's per-operation timeout is abandoned and counted, and later deliveries run on a new goroutine, so they can overlap it. An observer must be safe for that.
- **Observations can be dropped.** The lane holds `ObservationQueue` (1024) observations. Past that, or while `MaxAbandoned` observations are abandoned, an observation is dropped. A dropped fact counts in `DroppedFacts` (before, only at the budget's bound); a dropped log line or `OnResult` call counts in the new `DroppedObservations`.
- **`Observer.OnStart` is only the audit gate.** It still runs on the probe's goroutine before the fingerprinter, the probe waits for it, and it fails closed. A probe it does not let through is now counted in `FailedGates`. Anyone who used `OnStart` as a progress or debug observer has a gate: a slow or failing progress line holds or stops the probe. Use `OnProbe` (`ProbeStarted`, `ProbeFinished`) for progress. The godoc of `Observer` and `EngineConfig`, the README ("Which hook for what") and OBSERVABILITY.md say which hook serves which purpose.
- **A fingerprinter's log lines are formatted before the application's `Logger` sees them.** `Options.Logger`, which the engine gives each fingerprinter, formats the line on the fingerprinter's goroutine and queues it. The application's `Logger` receives it as `Debugf("%s", line)` (or `Infof`, `Warnf`, `Errorf`), not with the fingerprinter's format and arguments. The engine's own result line keeps its format. With `NopLogger()`, `Options.Logger` is that `NopLogger` and nothing is formatted.
- **`OnProbe` no longer affects a probe.** Before, the probe waited for each fact up to one per-operation timeout. When the probe's context ended while `ProbeStarted` was delivered, the probe was not sent. Now `ProbeStarted` is queued and the fingerprinter is called at once. A panic or `runtime.Goexit` in `OnProbe` now counts in `FailedObservations` (before, it was ignored).
- **A cancellation from an observer is not synchronous.** A callback that cancels the scan's context from `OnResult` ends the scan at the scan's next check of its context, not necessarily before the next probe; one with `MinInterval` set ends it in the wait.

### Added

- `core.Engine.Flush(ctx)`: waits until the observations queued before it were delivered, abandoned at their bound or dropped, or until ctx ends. A nil or zero `Engine` returns nil.
- `core.ObservationQueue`.
- `core.EngineStats.DroppedObservations` and `core.EngineStats.FailedGates`.

### Fixed

- **A `Logger` inside a fingerprinter ran on the probe's goroutine.** A `Logger` that blocked or called `runtime.Goexit` where a fingerprinter logged (every built-in session logs each exchange) held or ended the probe. A match became an error, the early stop was lost, the next fingerprinter was sent and `Report.Best` changed. A blocked one took a unit of the probes' budget, so at `MaxAbandoned` it refused probes of other targets. Now the line is queued: the fingerprinter goes on at once, and the probes' budget is not touched.
- **A blocked observer changed which probes a scan sent.** Under a deadline, an `OnResult`, an engine `Logger` line or an `OnProbe` fact that blocked held the probe's goroutine, and in a parallel scan its `MaxConcurrency` slot, until the context ended. Later probes then never ran. Now no probe waits for an observation.
- **`OnResult` and the engine's `Logger` line had no budget.** v0.14.0 abandoned them without counting them against the observations' `MaxAbandoned`, so repeated blocked calls were unbounded. Now every observation is a delivery of the lane. While `MaxAbandoned` of them are abandoned, the rest are dropped and counted.
- **The `Logger` line for a recovered error-method panic was waited for.** The probe's decision step waited up to one timeout for it. It is now queued on the lane.

### Correction to v0.14.0

The notes of v0.14.0 and the documentation of v0.14.0 and v0.14.1 claimed more than the code did:

- The v0.14.0 summary said that "observation callbacks no longer change what a scan reports or sends". A `Logger` that a fingerprinter called was a step of its probe: one that blocked or called `runtime.Goexit` there changed the result, the early stop, the probes sent and `Report.Best`. An `OnResult`, engine `Logger` line or `OnProbe` fact that blocked under a deadline cost later probes. Since v0.15.0 it is true.
- Breaking, "`Observer.OnResult` and the `Logger` only observe", held for a panic or `runtime.Goexit` in the engine's own calls. It did not hold for a call that blocked under a deadline, nor for a `Logger` inside a fingerprinter. Since v0.15.0 it holds for both.
- Breaking, "Observations have a budget of their own … at its bound facts are dropped and counted, and no probe is refused", held for `OnProbe`. `OnResult` and the engine's `Logger` line were not counted against any budget, so their abandoned calls were unbounded. A `Logger` inside a fingerprinter used the probes' budget. Since v0.15.0 every observation is on the lane, within the observations' budget.
- Fixed, "an `OnResult` or `Logger` that panics, calls `runtime.Goexit` or blocks changes neither a result, the early stop, the probes sent nor `Report.Best`", was false for one that blocked (the probes sent, `Report.Best`) and for the `Logger` a fingerprinter calls. Since v0.15.0 it is true.
- `EngineConfig.OnProbe` said "It cannot change what the engine does, with one exception". Under a deadline a blocked fact delayed its probe, and later probes were cancelled. Since v0.15.0 no probe waits for a fact, and the exception is gone.
- LIMITATIONS.md documented the `Logger` inside a fingerprinter as a step of the probe. That was a defect, not a limitation, and it is fixed.

### Documentation

- README: "Which hook for what". OBSERVABILITY.md: the hooks by purpose, the observation lane, `Flush`, `DroppedObservations` and `FailedGates`. API.md, ARCHITECTURE.md (observation lane), ERRORS.md (operation `observer` is the gate only), SECURITY.md and the godoc of `Observer`, `Logger`, `EngineConfig`, `EngineStats` and `Engine.Flush`.
- LIMITATIONS.md: observations arrive later and can be dropped; a fingerprinter's lines are formatted when logged; no drain of abandoned calls (only observations have `Flush`); the session hook can exceed `MaxAbandoned` by one per open session.
- TESTING.md: rows C1, C5, C6, C8, C10 and C11. C6 covers the observations' category. C8 has a deadline case and a `Logger` inside a fingerprinter. C5 no longer claims a capacity that a fingerprinter's `Logger` took.
- `examples/observe` reports progress with `OnProbe` and calls `Flush`.

### Tests

- `core/lane_test.go` (testing/synctest; each fails on v0.14.0):
  - `TestLoggerInAFingerprinterOnlyObserves`: a `Logger` that calls `runtime.Goexit` or blocks on a fingerprinter's exchange line, sequential and parallel. The match, the early stop, the probes sent and `Report.Best` are unchanged, and the probes' budget is not used.
  - `TestBlockedLoggerInAFingerprinterRefusesNoOtherTarget`: at `MaxAbandoned` 1, such a `Logger` for one target refuses no probe of another.
  - `TestBlockedObserverDoesNotCancelLaterProbes`: under a deadline, a blocked `OnResult` (sequential, and parallel at `MaxConcurrency` 1), engine `Logger` line or `OnProbe` fact does not cost the next probe its match.
  - `TestAbandonedObservationsStayBounded`: eight blocked `OnResult` calls or `Logger` lines leave exactly `MaxAbandoned` (2) abandoned and six dropped.
- `core`:
  - `TestObservationLane` (capacity, Goexit before and after abandonment, `Flush`).
  - `TestEngineOptionsLogger`.
  - `TestHelperGuards` now covers the queued `Logger` a fingerprinter gets.
  - `TestOnStartIsAnAuditGate` asserts `FailedGates`.
  - `TestC01BlockingCallbackEndsAtTheContext`: an observer that blocks is not waited for; `Detect` returns its match at once.
  - The tests that read what an observer collected call `Flush` first. `TestObserverCallsTheEngine` (L10) cancels from `OnResult` under `MinInterval`, and its fingerprinters count atomically, since `OnResult` runs beside the scan.
- `e2e`: `TestLoggerFailureClosesEveryConnection` counts a fingerprinter's formatted lines per protocol and asserts that the failure is counted.

### Consumers

- `otprobe` (cmd/otprobe, go-otfp v0.14.0) is unchanged here. Its `--debug` flag writes the start line from `Observer.OnStart`, so that line is a gate, and the result line from `OnResult`. It moves to v0.15.0 in a release of its own. That release writes both lines from `OnProbe` and calls `Flush` before it exits. No other module in the organisation depends on go-otfp: a code search of the organisation's `go.mod` files on 2026-12-05 finds only this repository's two modules and review probes, which are not consumers.

---

## v0.14.1

**Date:** 2026-12-05
**Previous release:** v0.14.0

`otprobe` is built on go-otfp v0.14.0 (was v0.13.0). The library is unchanged.

### Changed

- `otprobe`: requires go-otfp v0.14.0. For `otprobe` users, v0.14.0 changes:
  - **A bound per probe.** The engine stops waiting for one probe at ten times `--timeout` (`EngineConfig.ProbeTimeout`, which `otprobe` does not set), whatever `--deadline`. A built-in fingerprinter whose waits add up to more, for example against a peer that answers each request just before `--timeout`, now ends there. Such a probe is a timeout: exit `5` when nothing matched or answered, JSON `kind` `timeout`.
  - **The `--debug` output and the log only observe.** A failure of the `--debug` observer's result line, or of a log line, is counted by the library and no longer becomes the probe's result. Before, it replaced a match with an error and gave exit `10`. The `--debug` observer's start line remains a step of its probe: if it fails, the probe is not sent and is internal (exit `10`); if it blocks, the probe ends at the bound.
  - **`Fingerprinter.Info`** is called once, when the registry is built. `otprobe`'s fingerprinters are the built-in ones, so nothing changes for it.

### Fixed

- `otprobe` classified a `DetectError` of operation `logger` as internal (exit `10`). go-otfp v0.14.0 no longer produces it, and operation `observer` now means only the start callback; `docs/exitcodes.md` says so.

### Tests

- `cmd/otprobe`:
  - `TestAFailingObserverKeepsTheOutcome`: a `Logger` and an `Observer.OnResult` that panic leave the match and exit `0`. It fails on go-otfp v0.13.0, where the result was an error.
  - `TestTheProbeBoundIsATimeout`: a probe abandoned at `ProbeTimeout` under a context that never ends gives exit `5` and JSON `kind` `timeout`.
  - `TestOutcome`: its observer case is the start callback.

---

## v0.14.0

**Date:** 2026-12-05
**Previous release:** v0.13.1

Every wait of the engine for application code now has a bound of the library's own, `context.Background()` included. Observation callbacks no longer change what a scan reports or sends. `Fingerprinter.Info` is called only by `Register`. The session hook that ends a probe's I/O is counted (otfabric/engineering policy 1.9, CONC-R01 and CONC-R02; ADR-0021 Decision 3). No exported identifier is removed or changed; the additions are listed below. `otprobe` is unchanged and still built on go-otfp v0.13.0; it moves to this release in a release of its own.

### Breaking

- **Each probe has a bound of the engine's own.** `EngineConfig.ProbeTimeout` bounds how long the engine waits for one probe, all its steps included. Zero or negative means `DefaultProbeTimeoutFactor` (10) times the target's per-operation timeout (`Target.EffectiveTimeout`), so 30 s by default. No value disables it. Past it, the probe is abandoned and counted as when its context ends: the result's error wraps `ErrAbandoned` and `context.DeadlineExceeded`. Before, a context that never ends (`context.Background()`) was waited for without a bound. A fingerprinter, `Dialer`, `Authorize` or `Observer.OnStart` of the application that runs longer than the bound now ends its probe with that error. So does a built-in fingerprinter that makes more than ten waits of up to one timeout each, for example against a peer that answers each request just before its timeout, or with a long list of `s7` `CalledTSAPs`; its context ends at the bound, so it stops at once. Set `ProbeTimeout` to allow more time.
- **`Observer.OnResult` and the `Logger` only observe.** A probe now decides whether its result stops the scan (`stopAfter`) as soon as the result is settled, before any observer is called. An `OnResult` or `Logger` call that panics or calls `runtime.Goexit` no longer replaces the probe's result with a `*DetectError` of operation `observer` or `logger`. It no longer cancels the early stop, sends a further probe or changes `Report.Best`: the result stays, and the failure is counted (`EngineStats.FailedObservations`). One that blocks is abandoned as before, but the probe's result is the settled one, not an `ErrAbandoned` error. A consumer that read such an error result as a failed observer now finds the probe's own result and the counter.
- **The Logger a fingerprinter gets in its `Options` recovers panics.** `Options.Logger` is a wrapper of `EngineConfig.Logger`. A panic in the application's Logger, where a fingerprinter calls it, is recovered and counted (`FailedObservations`), and the probe goes on; before, it became the probe's error. A `runtime.Goexit` or a block there still ends or holds the probe (LIMITATIONS.md). A fingerprinter that type-asserts `Options.Logger` to the application's type no longer gets it.
- **Observations have a budget of their own.** Abandoned `OnProbe`, `OnResult` and `Logger` calls count against a second `MaxAbandoned` (`EngineStats.AbandonedObservations`): at its bound facts are dropped and counted, and no probe is refused. Before, they shared one budget with probes, so an `OnProbe` that blocked for one target refused probes of every target. `EngineStats.Abandoned` is the sum of both categories.
- **`Fingerprinter.Info` is called once, by `Register`.** `Registry.Get`, `All`, `Plan`, `Protocols` and the engine go by the `Info` that `Register` kept, and never call `Info` again. An `Info` whose answer changes after `Register` is no longer followed.
- **The session hook is counted.** When a probe's context ends, a built-in fingerprinter's session calls the `Dialer` connection's `SetDeadline` to end its I/O. That call is application code. It now runs through `Options.AfterFunc`: it counts in `EngineStats.Abandoned` (category of probes) while it runs, and the session's `Close` waits for it at most one timeout. When that category is full as the session starts, the hook is not armed, and the session's I/O ends at its own deadline.
- **Allocations.** A `Detect` with no decision point allocates 8 times (was 4), and a `Scan` of one probe 14 (was 12): the probe's bound.

### Added

- `core.EngineConfig.ProbeTimeout` and `core.DefaultProbeTimeoutFactor`.
- `core.EngineStats.AbandonedObservations` and `core.EngineStats.FailedObservations`.
- `core.Options.AfterFunc`: a `context.AfterFunc` whose call is counted in the engine's budget and recovered, with a stop that waits for it at most a bound. The built-in sessions use it; a fingerprinter of the application's may.

### Fixed

- **`Info` ran outside the engine's waiting.** A parallel scan called `Info` on a probe's goroutine that it waited for without a bound, where a panic ended the process; a sequential scan, `Detect`, `Plan` and the registry called it on the caller's goroutine. Now no `Info` runs after `Register`.
- **A failing observer changed a scan's outcome.** See Breaking: an `OnResult` or `Logger` that panics, calls `runtime.Goexit` or blocks changes neither a result, the early stop, the probes sent nor `Report.Best`.
- **An `OnProbe` that blocked refused unrelated probes.** See Breaking: separate budgets.
- **A context that never ends was waited for without a bound.** See Breaking: `ProbeTimeout`.
- **The session hook ran uncounted.** See Breaking.
- The default bound saturates: a target timeout above a tenth of the `time.Duration` range does not wrap it to a negative value.

### Correction to v0.12.0

The notes of v0.12.0 and the documentation of v0.12.0 to v0.13.1 claimed more than the code did:

- v0.12.0 said that at `MaxAbandoned` new probes are refused "without calling any application code". A scan called `Fingerprinter.Info` before that check. Since v0.14.0, it is true.
- v0.12.0 said that `Scan` and `Detect` return when the probe's context ends. That held for the callbacks it listed, and not for `Info`, nor for the end of a parallel scan, which waited for each probe's goroutine without a bound. Since v0.14.0, it holds for every wait, and a context that never ends is bounded by `ProbeTimeout`.
- ARCHITECTURE.md and the comment of the parallel scan's wait (`core/engine.go`) said that a probe's goroutine calls application code only inside jobs. `Info` ran outside them. Both are corrected.
- `EngineConfig.OnProbe` said that it "cannot change what the engine does". One that blocked used the budget that refuses probes. Since v0.14.0 it cannot.
- v0.12.0 had no Breaking and no Consumers section, although it changed default behaviour: `Scan` and `Detect` returned at the context's end with `ErrAbandoned` results where they had waited, and probes were refused at 64 abandoned calls (`RefusedByCapacity`). Its only consumer, `otprobe`, moved to it in v0.13.1, whose notes describe the effect.

### Documentation

- API.md, ARCHITECTURE.md ("Waiting for application code"), OBSERVABILITY.md, SECURITY.md and the contracts of `EngineConfig`, `Observer`, `Logger`, `Registry` and `Engine.Scan` describe the probe's bound, the two categories, `Info` at `Register` and `OnStart` as an audit gate. `OnStart` fails closed: when it panics, calls `runtime.Goexit` or is abandoned, the probe is not sent. The README's quick start bounds its context and names `ProbeTimeout`. API.md and LIMITATIONS.md no longer say that a context that never ends is waited for.
- LIMITATIONS.md: a `Logger` a fingerprinter calls is a step of its probe; `MaxAbandoned` is checked when a probe starts, so concurrent scans can exceed it; a probe the early stop cancelled gives its `MaxConcurrency` slot back when it is abandoned; a probe still in I/O at the deadline is usually reported as abandoned, not as a timeout.
- TESTING.md: rows C1, C2, C5, C8, C10, C11 and C12. C5 has a budget per category, C8 cites tests that assert the outcome is unchanged, the `Info` cases are in C1, C2 and C10, and C11 applies.

### Tests

- `core/bounds_test.go` (testing/synctest; each test fails on v0.13.1):
  - `TestInfoIsCalledOnlyAtRegister`: `Info` called once, and an `Info` that blocks (sequential and parallel), calls `runtime.Goexit` (sequential and parallel) or panics (parallel, in a child process) after `Register`.
  - `TestObserverFailureKeepsTheOutcome`: `OnResult` that panics, calls `runtime.Goexit` or blocks, and a `Logger` that panics, sequential and parallel. The match, the early stop, the probes sent and `Report.Best` are unchanged, and the failure is counted.
  - `TestAbandonedObservationsRefuseNoProbe`: blocked `OnProbe` calls for one target refuse no probe of another.
  - `TestTheCancellationHookIsCounted`: the session hook is counted under `MaxAbandoned`.
  - `TestScanWithoutDeadlineIsBounded`: `context.Background()`, sequential and parallel, the default and a configured `ProbeTimeout`.
  - `TestOnStartIsAnAuditGate`: `OnStart` that panics, calls `runtime.Goexit` or blocks, sequential and parallel; the probe is not sent.
- `core`:
  - `TestProbeBound`; `TestAfterFunc` (stopped before the context ends, at capacity, returning within and outlasting the bound); `TestHelperGuards`.
  - `TestObserverThatDoesNotReturnNormally`, `TestLoggerThatDoesNotReturnNormally` and `TestGoexitEndsOneProbeOnly` now assert that a failing `OnResult` or `Logger` keeps the result.
  - `TestC05AtCapacityRefusesPromptly` asserts that a refused probe's fact is delivered.

### Consumers

- `otprobe` (cmd/otprobe, go-otfp v0.13.0) is unchanged here; it moves to v0.14.0 in a release of its own, which adjusts its exit code `10` (internal). A failure of its `--debug` observer's `OnResult` or of a `Logger` is no longer a probe's result; its `OnStart` writes to stderr, and one that blocks there ends its probe at the bound. Its scans run under `--deadline` or an interrupt, and its probes are the built-in fingerprinters. A probe of more than ten slow waits now ends at the default `ProbeTimeout` (ten times `--timeout`) with `ErrAbandoned`, and that bump classifies it as a timeout. No other module in the organisation imports go-otfp (search of the organisation's `go.mod` files).

---

## v0.13.1

**Date:** 2026-12-05
**Previous release:** v0.13.0

`otprobe` is built on go-otfp v0.13.0 (was v0.11.0). The library is unchanged.

### Changed

- `otprobe`: requires go-otfp v0.13.0. For `otprobe` users, v0.12.0 and v0.13.0 change:
  - **`--deadline` and interrupts.** When the scan's context ends, the engine no longer waits for a probe that is still running: the scan returns at once, and the probe's result is an error wrapping `core.ErrAbandoned` ("... had not returned: the probe's context ended ..."). Before, `otprobe` waited for the fingerprinter or its dialer to return. A probe the context ended before it started reports the context's error. The exit codes are unchanged: after `--deadline` such a probe counts as a timeout (exit `5` when nothing matched or answered, JSON `kind` `timeout`), as `docs/exitcodes.md` documents.
  - **Error methods.** A scan inspects each probe's error (`StopOnRefused`) on the probe's goroutine, inside the engine's accounting. The errors `otprobe` sees come from go-otfp's fingerprinters, its dialer (`netdial.ReplyError`) and the standard library, whose methods neither block, panic nor call `runtime.Goexit`; results, exit codes, JSON output and `--debug` lines are otherwise unchanged.
  - **What does not reach `otprobe`.** A scan's context ends only at `--deadline` or an interrupt, after which no probe starts, so `EngineConfig.MaxAbandoned` (64) never refuses a probe of `otprobe`. `Engine.Stats` is not reported.

### Fixed

- `otprobe` classified a probe ended by the scan's context as a failure of the fingerprinter: with go-otfp v0.13.0, `--deadline` would exit `10` (internal) instead of `5` (timeout). Such a result (`core.ErrAbandoned`, or a `core.DetectError` that is the context's own error) is a timeout after `--deadline`, and neither internal nor transport after an interrupt. No release of `otprobe` was affected: v0.13.0's `otprobe` is built on go-otfp v0.11.0.

### Tests

- `cmd/otprobe`: `TestAnAbandonedProbe` (a fingerprinter that ignores its context, the scan's deadline or cancellation ends it: exit code and JSON `kind`), `TestAProbeNotStarted` (`Engine.Detect` with an ended context; a fingerprinter's own error wrapping a deadline keeps its kind). Both fail on go-otfp v0.13.0 without the change; `TestExitCodes/deadline` failed on it too.

---

## v0.13.0

**Date:** 2026-12-04
**Previous release:** v0.12.0

A scan decides whether a probe's result stops it on the probe's own goroutine, inside the waiting and accounting that v0.12.0 put around application code (otfabric/engineering policy 1.9, CONC-R01 and CONC-R02). One field is added to `core.EngineStats`; no exported identifier is removed or changed. `otprobe` is unchanged and still built on go-otfp v0.11.0.

### Breaking

- **The methods of a probe's error run on the probe's goroutine, sequential scans included.** With `StopOnRefused`, a scan inspects each probe's error; the `Error`, `Is`, `As` and `Unwrap` methods of an error a fingerprinter returns are the application's. Before, a sequential scan called them on the caller's goroutine after the probe ended, and a parallel scan on the probe's goroutine after the probe was no longer waited for. Now both call them as the probe's last step, on the goroutine the engine runs the probe on. A method must not rely on running on the goroutine that called `Scan`.
- **A panic in such a method no longer reaches the caller of a sequential `Scan`.** It is recovered as in a parallel scan: the probe's result is kept, the probe does not stop the scan, and the panic is counted (`EngineStats.RecoveredPanics`) and given to `Logger.Errorf` with its stack.

### Changed

- **`Scan` returns when the probe's context ends, also while an error method runs.** Before, a method of a probe's error that blocked held a sequential scan, and the end of a parallel one, until it returned, however long after the context ended. Now the scan stops waiting when the probe's context ends: the probe's result is the one it had settled, it does not stop the scan, and the probe counts as abandoned (`EngineStats.Abandoned`, `MaxAbandoned`) until the method returns.

### Added

- `core.EngineStats.ExitedErrorMethods`: the methods of a probe's error that called `runtime.Goexit` while a scan inspected them.

### Fixed

- **`runtime.Goexit` in a method of a probe's error no longer loses the result or the scan.** In a parallel scan the probe's result was dropped from `Report.Results`; in a sequential scan the caller's goroutine ended. Now the result is kept, the probe does not stop the scan, and the exit is counted (`ExitedErrorMethods`).

### Documentation

- API.md, ARCHITECTURE.md, OBSERVABILITY.md (`ExitedErrorMethods`), TESTING.md (rows C1, C10, C11) and the `Engine.Scan` contract and docs/api describe where error methods run. LIMITATIONS.md no longer lists `runtime.Goexit` in a probe's error.

### Tests

- `core`: `TestC01BlockingErrorMethodEndsAtTheContext` (sequential and parallel), `TestC10GoexitInErrorMethod` (panic and `runtime.Goexit`, sequential and parallel), `TestDetectDoesNotInspectTheError`, `TestAStoppedSequentialScanDoesNotInspectFurtherErrors`.

### Consumers

- `otprobe` (cmd/otprobe, go-otfp v0.11.0): uses `StopOnRefused` through `core.DefaultEngineConfig`, and its `--source-addr`/`--proxy` dialer (internal/netdial); the errors a scan inspects come from go-otfp's fingerprinters, that dialer (`netdial.ReplyError`) and the standard library, whose methods neither block, panic nor call `runtime.Goexit`; its results, exit codes, JSON output and `--debug` lines are unchanged. No other module in the organisation imports go-otfp.

---

## v0.12.0

**Date:** 2026-12-04
**Previous release:** v0.11.1

The engine waits for application code only until the probe's context ends, and counts what it stops waiting for (otfabric/engineering policy 1.9, CONC-R01 and CONC-R02). No exported identifier is removed or changed; the additions are listed below. `otprobe` is unchanged and still built on go-otfp v0.11.0.

### Changed

- **`Scan` and `Detect` return when the probe's context ends.** Before, they waited for a fingerprinter, `Dialer`, `Observer` callback, `Logger` method or `OnProbe` call until it returned, however long after the context ended. Now such a call is abandoned: the probe's result is a `*core.DetectError` whose cause wraps `core.ErrAbandoned` and the context's error (an `Authorize` decision still pending refuses with `ErrLateDecision`, as before, but is now counted too). The abandoned call keeps running; nothing it returns later is reported (`OnResult` is not called, and the one `ProbeFinished` fact is the abandoned one). A context that never ends is waited for, as before.
- **Facts that follow the end of a scan's context are not waited for.** The abandoned probe's `ProbeFinished` and the `SkipCancelled` skips are delivered on a goroutine of their own and can reach `OnProbe` after `Scan` returned.
- **A probe whose context ended before it started is not started.** Its result is a `*core.DetectError` with the context's error, and its fact a `ProbeSkipped` with `SkipCancelled`; with `Authorize` set it is refused with `ErrLateDecision` without asking, as before.

### Added

- `core.EngineConfig.MaxAbandoned` (`core.DefaultMaxAbandoned`, 64): the number of abandoned calls an engine lets run, across its scans, before it refuses new probes at once, without calling any application code: a `*core.RefusedError` with `By` `core.RefusedByCapacity` and cause `core.ErrCapacity`. Facts are dropped at that bound and counted.
- `core.Engine.Stats` and `core.EngineStats`: the abandoned calls still running, the probes refused at capacity, the facts dropped, and the panics recovered from error methods in parallel scans.
- `core.ErrAbandoned`, `core.ErrCapacity`, `core.RefusedByCapacity`.

### Fixed

- **An `Info` that calls its registry no longer deadlocks it.** `Registry` keeps each fingerprinter's `Info` from `Register`, called with no lock held, and calls no `Info` under its lock.
- **A parallel scan inspects a probe's error outside its lock.** The methods of an error a fingerprinter returns no longer run while the scan's lock is held, so a slow one delays only its own probe.
- **A panicking error method of a probe's result no longer ends the process.** In a parallel scan, a method of a probe's error that panics while the engine inspects it (`StopOnRefused`) is recovered: the result is kept, the scan goes on, and the panic is counted (`EngineStats.RecoveredPanics`) and given to `Logger.Errorf` with its stack. In a sequential scan the panic reaches the caller of `Scan`, on whose goroutine it happens; `Detect` does not inspect the error.

### Documentation

- Requirement 9 contracts on `Authorizer`, `EngineConfig.OnProbe`, `Observer`, `Logger`, `Registry` and `Engine.Scan`; OBSERVABILITY.md "Waiting for hooks, and what is abandoned"; ERRORS.md `ErrAbandoned` and `"capacity"`; TESTING.md "Callback isolation" (C1 to C12).
- otfabric/engineering policy 1.9 (was 1.7); the policy checker v1.9.0.

---

## v0.11.1

**Date:** 2026-11-30
**Previous release:** v0.11.0

`otprobe` is built on go-otfp v0.11.0 (was v0.10.0). The library is unchanged; two of its tests no longer fail intermittently under load.

### Changed

- `otprobe`: requires go-otfp v0.11.0. For `otprobe` users, v0.11.0 changes:
  - **Late connections.** `otprobe`'s dialer (direct, `--source-addr` or `--proxy`) may return a connection after a probe's time has run out. The library now closes it and sends nothing on it.
  - **Probe goroutines.** Each probe of a scan runs on a goroutine of the engine, sequential scans included. The results, the exit codes, the JSON output and the `--debug` lines on stderr are unchanged.
  - **IEEE 2030.5 over TLS.** `tls://` and `--tls` still do not verify the server's certificate, so GET /dcap is sent as before. Only an application's own `Target.TLS` that verifies changes this.
  - **What does not reach `otprobe`.** It sets neither `EngineConfig.Authorize` nor `OnProbe`, has no `--dry-run`, and does not call `Engine.Detect`. The decision points, the probe facts and `Detect`'s `MaxIntrusiveness` check of v0.11.0 are for applications of the library only (LIMITATIONS.md).
- Release workflow: `go-package-release.yml` and `go-binary-release.yml` at otfabric/.github v3.9.0 (was v3.8.0). These refuse RELEASE.md notes that a `**Status:** draft` line marks as a draft.

### Tests

- `internal/chaos` `ClosedUDP` keeps the closed port reserved until the test ends, with a socket connected to the discard port. Before, it released the port, and the kernel could hand it out again: to the probe as its own source port (the probe then read its own datagram) or to another test's socket. On Windows, where a connected socket discards datagrams from other peers and no ICMP is sent, the port is released as before. `internal/wire` `TestDatagramPortUnreachable` bounds the refusal by the first receive window, not by 500 ms.
- `internal/httpx` `TestLimits` no longer counts the fake peer's 64 KiB read buffer against the client's allocation budget: the peer now allocates before the count starts.

---

## v0.11.0

**Date:** 2026-11-30
**Previous release:** v0.10.0

The application decides every probe before it is sent and receives typed facts of each one (otfabric/engineering policy 1.7: SEC-R02 application-defined enforcement, OBS-R02 security-relevant facts). A fingerprinter or callback that calls `runtime.Goexit` ends its probe only. IEEE 2030.5 keeps the verification of the caller's TLS configuration. `otprobe` is unchanged and still built on go-otfp v0.10.0.

### Breaking

- **`Engine.Detect` applies `MaxIntrusiveness`.** A fingerprinter graded above the engine's `MaxIntrusiveness` is no longer called; its result's `Error` is a `*core.RefusedError` (`By` `"intrusiveness"`), with a nil error from `Detect`. Before, `Detect` called it with the passive options, against what `Options.MaxIntrusiveness` documents; the built-in read-only fingerprinters (SunSpec, Sparkplug B) then sent nothing and returned a no-match, a fingerprinter of an application's own could send. A consumer that calls `Detect` for SunSpec or Sparkplug B under a passive configuration now sees an error result instead of a no-match; `otprobe` does not call `Detect`, and `Scan` is unchanged.
- **Each probe runs on a goroutine of the engine.** Sequential scans now run each probe on a goroutine of their own and wait for it, as parallel scans did. A fingerprinter, `Observer`, `Logger` or `Dialer` that calls `runtime.Goexit` (a test's `t.FailNow`) ends that probe with an error that wraps `core.ErrCallbackExited`, and the scan goes on; before, it ended the caller's goroutine in a sequential scan and dropped the probe's result in a parallel one, although the documentation said that a callback that does not return normally becomes the probe's error. `OnResult` is not called for such a probe. A callback must not rely on running on the goroutine that called `Scan`; the only consumer, `otprobe`, does not (its `--debug` observer writes to stderr, as it does under `--parallel`).
- **IEEE 2030.5: a `Target.TLS` that verifies is honoured.** The fingerprinter's GET /dcap handshake starts from a clone of `Target.TLS`, as `Target.TLS` documents, presenting no client certificate; before, it always used a configuration that does not verify. With a configuration that verifies, a server whose certificate does not verify gets no GET /dcap: the evidence says so and the result rests on the TLS flight. With `tls://`, `otprobe --tls` or no `Target.TLS` nothing changes.

### Added

- `core.EngineConfig.Authorize` (`core.Authorizer`) and `core.Probe`: a decision per probe of `Scan` and `Detect`, asked after the engine's selection and before the fingerprinter is called. An error refuses; so do a panic, `runtime.Goexit` and an allow after the probe's context ended (`core.ErrLateDecision`); a decision still pending when the context ends refuses without being waited for. A refused probe sends nothing and has a `*core.RefusedError` as its result's error.
- `core.RefusedError`, `core.ErrRefused`, `core.RefusedByAuthorize`, `RefusedByDialer`, `RefusedByIntrusiveness`, `core.ErrCallbackExited`. A `Dialer` that refuses returns an error wrapping `core.ErrRefused`; `core.ClassifyDial` then reports a `*core.RefusedError` instead of a `*core.ConnectionError`.
- `core.Engine.Plan`: the probes a scan considers, in order, without sending anything (a dry run).
- `core.EngineConfig.OnProbe` and `core.ProbeFact`, `ProbeStage` (skipped, refused, started, finished, withdrawn), `SkipReason`, `ProbeCounts` (connections, octets written and read, discarded datagrams, stray, read and trace bounds reached), `core.Anomaly` and `core.Options.Note`: typed facts of every probe, keyed by the scan and the attempt (`Probe.DetectionID` = `Result.DetectionID`). A panic or `runtime.Goexit` in `OnProbe` is ignored; unset it costs nothing.

### Changed

- `core.Options.Dial` closes a connection the `Dialer` returns after the context ended and fails with the context's error, so nothing is sent on it (the built-in fingerprinters already sent nothing; a fingerprinter of an application's own could).
- The cause of a callback's error unwraps to the value it panicked with when that is an error.
- With `Authorize` or `OnProbe` set, a result's `DetectionID` is the engine's, the one the decision and the facts carry.
- The engine's own path makes two more allocations per probe (the probe's goroutine): 4 per `Detect` and 12 per one-probe `Scan` with go1.27.4 (were 2 and 10); `TestUnsetPathAllocationBudget` pins them.
- SECURITY.md: decision points, failures, grants, identity and TLS. OBSERVABILITY.md: probe facts and `runtime.Goexit`. LIMITATIONS.md: what the decision points and facts do not cover (no callback per step, direct fingerprinter calls, no `otprobe --dry-run`). API.md, ERRORS.md, ARCHITECTURE.md, TESTING.md, docs/FEATURE-STATUS.md and docs/api describe the changes.
- Policy pin 1.7 (`.otfabric/policy.yaml`, otfabric-policy v1.7.0 in docs.yml, AGENTS.md).

### Tests

- `core`: `TestAuthorizeFailureNeverGrants` (error, panic, `runtime.Goexit`; sequential and parallel; a loopback listener sees nothing), `TestAuthorizeLateAllowRefuses`, `TestAuthorizeSeesTheProbe`, `TestDetectHonoursMaxIntrusiveness`, `TestPlanSendsNothing`, `TestDialerRefusal`, `TestDialLateAllowRefuses`, `TestRefusedErrorText`, `TestGoexitEndsOneProbeOnly` (`OnStart`, `OnResult`, `Logger`, fingerprinter), `TestProbeFactsOfAScan`, `TestProbeFactsOfACancelledScan`, `TestOnProbeCannotChangeAnOutcome`, `TestProbeCountsAndNote`, `TestStageAndReasonStrings`, `TestUnsetPathAllocationBudget`.
- `internal/wire`: `TestSessionNotesAnomalies`. `protocols/ieee2030`: `TestDcapKeepsTheCallersVerification`, `TestDcapConfigFromTheCaller`.
- `e2e`: `TestRefuseAllSweep` (every built-in fingerprinter, IEC 104 with `StartDT`, identify mode with read-only probes, through `Plan`, `Scan` and `Detect`, refused by error, panic and `runtime.Goexit`, sequential and parallel: no connection, octet or datagram reaches a loopback TCP and UDP port), `TestRefusingDialerSweep`, `TestAuthorizeAgainstDevices` (the in-repo devices on loopback, facts joined to results).

---

## v0.10.0

**Date:** 2026-11-15
**Previous release:** v0.9.1

The library is unchanged. `otprobe` asks for a confirmation before it changes a station's state.

### Breaking

- **`otprobe`: `--iec104-startdt` needs `--yes`.** Starting data transfer at an IEC 104 station takes data transfer and the acknowledged events from a connected control centre, so `otprobe detect --identify --iec104-startdt` now also needs the confirmation `--yes`, as the organisation's CLI standard asks for a state-changing step. Without it the command exits 2 (`usage`, JSON code `confirmation_required`) and sends nothing. A script that used `--iec104-startdt` adds `--yes`.

### Changed

- `otprobe`: new flag `--yes`, which confirms a step that changes a station's state (today only `--iec104-startdt`); alone it changes nothing.
- docs/cli.md, docs/exitcodes.md and FINGERPRINTS.md describe the confirmation.

---

## v0.9.1

**Date:** 2026-11-15
**Previous release:** v0.9.0

`otprobe` is built on go-otfp v0.9.0, so the library changes of v0.9.0 (Breaking, Changed and Fixed below) now reach `otprobe`. The library is unchanged.

### Changed

- `otprobe`: requires go-otfp v0.9.0 (was v0.8.0).

---

## v0.9.0

**Date:** 2026-11-15
**Previous release:** v0.8.1

Library changes are those of go-otfp v0.9.0. No exported identifier is added, removed or changed. `otprobe` v0.9.0 is still built on go-otfp v0.8.0, as a nested module that requires a released library: the entries marked `otprobe` below take effect in v0.9.0, and the library entries reach `otprobe` with the release that builds it on v0.9.0.

### Breaking

- **DNP3: a station whose LINK_STATUS comes from a reserved address is not identified.** In identify mode the READ goes to the address the LINK_STATUS came from; when that is a reserved address (0xFFF0–0xFFFF, the self address 0xFFFC included), no READ is sent. The station is still detected (same confidence and outstation address), but its result has no `Identity` and one evidence line says that identify was skipped. A caller that needs the identity of such a station reads it with a DNP3 master at the outstation's own address.
- **KNX: only a DESCRIPTION_RESPONSE ends the UDP round trip.** A datagram of another KNXnet/IP service (a SEARCH_RESPONSE, for example) or the request's echo no longer ends it: it is kept and judged at the end of the window when no DESCRIPTION_RESPONSE arrived. A peer that answers with another service now takes up to the full window (`Target.Timeout`) before its result; a caller that scans many such peers sets `Target.Timeout` to the wait it accepts.
- **MMS: a high tag number of more than four octets is refused.** The BER decoder no longer accepts it as a TLV, so a reply that depends on one does not decode there. No MMS, ACSE or presentation tag needs more than four octets; a caller has nothing to change unless it relied on such a reply.

### Changed

- MMS: the BER search of a reply is linear in its length (at most 16 nesting levels); a high tag number is accepted with at most four tag octets.
- DNP3: identify sends its READ from the configured master address (`dnp3.Config.Master`), whatever master the LINK_STATUS named, and sends none to a reserved source address (0xFFF0–0xFFFF); such a station is still detected.
- KNX: only a DESCRIPTION_RESPONSE ends the round trip; another KNXnet/IP service or an echo is judged at the end of the window.
- Engine: in parallel scans a probe the early stop cancelled is not reported, whatever it returned (before, only a probe that returned `context.Canceled` was left out).
- OPC UA: the endpoint URL of the HEL brackets an IPv6 literal (`opc.tcp://[::1]:4840`).
- API.md, OBSERVABILITY.md, FINGERPRINTS.md and SECURITY.md describe the changes above.

- `otprobe`: a port sweep keeps the `--safe` (250 ms) and `--min-interval` gap between the ports that are probed too, and adds no wait for ports that no selected protocol uses.
- `otprobe`: an error message on stderr is printed as text, with control characters escaped (an unknown flag is no longer repeated raw).
- `otprobe`: a progress or debug callback of the engine that fails (a `*core.DetectError` of operation `observer` or `logger`) now exits 10 (internal) instead of 4 (transport). docs/exitcodes.md says so.
- `otprobe`: `--help` and docs/cli.md state that an explicit `--min-interval`, `--parallel` or `--all` takes precedence over `--safe`.
- CI: the nightly fuzz time input is passed through the environment and checked as a duration or a count.

### Fixed

- MMS: a scan whose context ends during identify reports the cancellation (a `*core.DetectError` or `*core.TimeoutError` that matches the context's error) instead of a result.
- Modbus, MQTT, S7, OpenADR, IEEE 2030.5, Sparkplug B: the connection is closed on every return path, including when a `Logger` does not return normally; `internal/wire` closes the session in that case too.
- Sparkplug B: a fingerprinter made by `New` no longer reads `sparkplugb.Filters` during `Detect`.
- Sessions: a connection from a caller's `Dialer` whose `SetDeadline` does not return normally no longer ends the process when the scan is cancelled.

---

## v0.8.1

**Date:** 2026-11-15
**Previous release:** v0.8.0

The go-otfp library is unchanged from v0.8.0. `otprobe` is built on go-otfp v0.8.0 (was v0.7.1).

### Changed

- `otprobe` has the library changes of v0.8.0 (see v0.8.0 below). For the tool this means:
  - `--path` follows the `Target.Validate` rule: a path that does not start with `/`, or holds a space or a control character, is invalid input (exit 3). The help and docs/cli.md say so.
  - The IEC 104 probe is the library's: TESTFR only by default and always with `--safe`; `--iec104-startdt` turns the STARTDT exchange on, as in v0.8.0, and is refused with `--safe`.
- LIMITATIONS.md no longer says that `otprobe` is built on v0.7.1.

---

## v0.8.0

**Date:** 2026-11-15
**Previous release:** v0.7.1

Library changes are those of go-otfp v0.8.0. `otprobe` v0.8.0 is still built on go-otfp v0.7.1, as a nested module that requires a released library: it has the changes marked `otprobe` below, and the other library changes with the release that builds it on v0.8.0.

### Breaking

- **IEC 60870-5-104: identify mode no longer starts data transfer.** `iec104.New()` sends TESTFR act and nothing else, in identify mode as in detect mode, at every intrusiveness level: no STARTDT, no S-format acknowledgement, no STOPDT. The result of identify mode is the result of detection with one evidence line that says so; `Identity` is nil (no `commonAddress`, no `asduTypes`) and the signature is `testfr=con` (was `testfr=con;startdt=con`). Before, identify mode started data transfer and acknowledged what the station sent, also under `SafeEngineConfig`: on a station with a control centre connected, data transfer moved to the probe's connection and the acknowledged events did not reach the control centre.
  - To get the previous exchange, opt in and allow read-only probes: register `&iec104.Fingerprinter{StartDT: true}` in place of `iec104.New()`, with `MaxIntrusiveness: core.ReadOnly` (the value of `DefaultEngineConfig`). With `otprobe`: `otprobe detect <target> --identify --iec104-startdt`.
  - With `StartDT` set and a scan that allows passive probes only (`SafeEngineConfig`, the zero `Options`), `Detect` returns a `*core.DetectError` of operation `startdt` and opens no connection, in detect mode too. `otprobe` refuses `--iec104-startdt` with `--safe`, and without `--identify`, with exit code 3.
  - `otprobe detect --identify` on an IEC 104 station prints `testfr=con` and no common address unless `--iec104-startdt` is given.

### Added

- `iec104.Fingerprinter.StartDT` (see above) and `iec104.MaxAPDUs` (256), the most APDUs its listening window reads.
- `otprobe detect --iec104-startdt`.
- `(*core.TimeoutError).Is`: every timeout of a probe matches `context.DeadlineExceeded` with `errors.Is`, whether the scan's context or the target's `Timeout` ended the operation (it matched only for the context's deadline).
- SECURITY.md: a table of what one probe reads and keeps per fingerprinter, and of the state each probe opens at the device. TESTING.md: the lifecycle contract matrix (L1 to L16). API.md: an ownership table.
- Tests: a limit test with an allocation budget per fingerprinter (`TestLimits`, `internal/fuzzkit.Limits`); a fuzz target for the HTTP response framer; one leak helper that compares goroutines by stack (`internal/chaos`); the tests run on a 32-bit architecture every night (`GOARCH=386`, `nightly.yml`).

### Changed

Each entry names the rule the code now follows.

- **A result is text.** Every string of a `Result` from a built-in fingerprinter (`Variant`, `Details`, each `Evidence` line, the `Fingerprint`, every `Identity` field, attribute key and value) holds graphic characters only (`unicode.IsGraphic`) and valid UTF-8: control characters (C0, DEL, C1), format characters, line and paragraph separators are dropped. A string read off the wire is cut to 512 runes, any string of a result to 4096; an evidence line, metadata value or identity attribute that is empty after that is absent. A caller sees strings cut at those lengths and none of the dropped characters in any of them. `mqtt.Sanitize` follows the same rule. The PROFINET software revision shows a prefix octet outside printable ASCII as `V`. OPC UA lists at most 16 distinct security policies. (SEC-R01)
- **`Target.Validate` checks `Host` and `Path`.** It refuses a `Host` with a space, a control character or `/`, and a `Path` that does not start with `/` or holds a space or a control character; `ParseTarget`, `Engine.Scan` and `Engine.Detect` return that error. Called directly, the OCPP, OpenADR and IEEE 2030.5 fingerprinters return a `*core.DetectError` of operation `request` for such a host, and OCPP for such a path (`Target.Path`, `ocpp.Config.Path`), before they connect. A caller that passed a path without the leading slash (`ocpp/CP-1`) now gets this error: write `/ocpp/CP-1`. Rule: `Host` and `Path` are one header value and the path of one request line. (SEC-R01)
- **The trace is bounded.** `Result.Exchanges` holds, per connection of a fingerprinter, at most 256 exchanges and 4 MiB of probes and responses, then one entry without octets whose label counts what was left out. (CONC-R02)
- **A UDP round trip reads at most 64 datagrams that are not its answer.** After that it ends as at the end of its window: with the first foreign datagram when there was one, otherwise with a `*core.DetectError` of operation `read` ("no answer among 64 datagrams") where it used to be a `*core.TimeoutError` once the window had passed. The debug log shows the first four discarded datagrams with their bytes and the rest as a count. (CONC-R02)
- **The IEC 104 StartDT exchange is bounded.** Its window reads at most 256 APDUs, and the identity lists the 16 lowest common addresses and type identifiers and counts the rest (`1,2,… (+4 more)`). (CONC-R02)
- **Integers are decoded within their type.** MMS: `localDetailCalled`, the two `maxServOutstanding` values and `version` of the Initiate-Response are decoded as the signed Integer32 and Integer16 they are; a value sent with the sign bit set is reported as the negative number it encodes, and contents that are not a value of the type (more than eight octets, out of range) leave the field out of the metadata and the signature. DNP3: an unsigned device attribute of more than eight octets is not rendered. BACnet: a tag is decoded with the length forms of two and four octets and the extended tag number, so a character string of more than 253 octets (an object or model name) is read whole; a length larger than what follows is not a tag. (SAFE-R01)
- **HTTP response sizes are compared with what arrived.** A chunk size or a Content-Length is compared with the octets read, not added to an offset, so the framer gives the same answer where `int` has 32 bits as where it has 64: a size larger than what arrived is a response that is not complete, a size that does not fit an `int` is not a response. (SAFE-R01)
- **Configuration is copied.** `NewEngine` copies `EngineConfig.Protocols` and `Exclude`, and `Engine.Config` returns copies. `sunspec.NewWithConfig`, `s7.NewWithConfig`, `dnp3.NewWithConfig` and `mms.NewWithConfig` copy their slices. `sunspec.DefaultBases` and `sparkplugb.Filters` are read and copied when a fingerprinter is constructed (a `sparkplugb.Fingerprinter` not made by `New` copies `Filters` at each `Detect`): a later change of the caller's slice or of the variable does not reach a fingerprinter. The fingerprinters no longer read the variables `iec104.Framer` and `dnp3.Framer`: assigning them changes no probe. The doc comments of `iec104.Parse`, `mqtt.ParsePacket`, `mqtt.ParsePublish` and `mqtt.ParseSuback` say that their results borrow the input. (SAFE-R02)
- **Callbacks are recovered.** An `Observer` callback or the `Logger` that does not return normally no longer ends the scan (or, with `Parallel`, the process): it becomes the error of that probe's result, a `*core.DetectError` of operation `observer` or `logger`, and the scan goes on. When `OnStart` does not return normally the fingerprinter is not run. (CONC-R02)
- **`Close` twice.** The second `Close` of an `mqtt.Client` returns nil and does nothing (it returned the connection's error). After `Close` its operations fail with a `*core.DetectError` that matches `net.ErrClosed`, as before; this is now documented. (CONC-R01)
- **Nil and zero values return errors.** The zero `core.Engine`, a nil `*Engine` and `NewEngine(nil, …)` have no fingerprinters: `Scan` returns `ErrNoFingerprinters` and `Detect` a `*ProtocolNotFoundError`. `Registry.Register(nil)` returns an error, as does `Register` on a nil `*Registry`. `mqtt.Framer(limit)` returns 0 for an empty slice. (API-R02)

- `otprobe`: the text and table formats, and `--debug`, write every value of a result as text. A character that is not graphic and an octet that is not UTF-8 appear as escapes (`\x1b`, `\n`, `\u202e`), so a value stays on its output line. JSON output is unchanged. (SEC-R01)
- `otprobe`: the help of `--safe` says that it refuses `--iec104-startdt`.
- `otprobe` is built on go-otfp v0.7.1, as v0.7.1 was. With the release built on v0.8.0, `--path` follows the `Target.Validate` rule above: a path that does not start with `/`, or holds a space, is invalid input (exit 3).

### Fixed

- `ieee2030`: the `/dcap` read closes its session, which releases the function it registered on the scan's context. Scans under one long-lived context no longer leave one registration each on it. (CONC-R01)

---

## v0.7.1

**Date:** 2026-11-14
**Previous release:** v0.7.0

The go-otfp library is unchanged from v0.7.0.

### Security

- `otprobe` is built with Go 1.26.11 (v0.7.0 was built with 1.26.10). Go 1.26.11 fixes GO-2026-6859 in `net/http`. govulncheck reports it as reachable from `otprobe` on 1.26.10, and not on 1.26.11.

### Changed

- `otprobe` is built on go-otfp v0.7.0 (was v0.6.0).
- CI: otfabric/engineering policy 1.6, the shared workflows v3.8.0, and one pull request workflow with a single required check. Releases now run the API compatibility gate before tagging.

---

## v0.7.0

**Date:** 2026-11-10
**Previous release:** v0.6.1

### Added

- `otprobe detect --proxy socks5://host:port` (or `socks5h://` to resolve host names at the proxy) sends every TCP probe, TLS included, through a SOCKS5 proxy (RFC 1928, CONNECT, no authentication). `--proxy` with a UDP target is invalid input (exit 3); a proxy that refuses is a transport failure (exit 4) with its reason in the result.
- `otprobe detect --source-addr <ip>` binds every probe, TCP and UDP, to a local address.
- Both build on `EngineConfig.Dialer` (v0.6.0). Library code is the same as v0.6.1.

---

## v0.6.1

**Date:** 2026-11-10
**Previous release:** v0.6.0

### Changed

- The bundled command-line tools are built on v0.6.0. Library code is the same as v0.6.0.

---

## v0.6.0

**Date:** 2026-11-10
**Previous release:** v0.5.1

### Added

- `core.Dialer`, `core.Options.Dialer`, `core.EngineConfig.Dialer` and `core.Options.Dial`: the caller supplies the function that opens every connection of a scan, TCP and UDP, to apply an address allowlist against the resolved IP, to dial through a proxy or to bind a source address. Nil keeps `net.Dialer` with the target's timeout. All built-in fingerprinters dial through it, including the IEEE 2030.5 `/dcap` re-dial; `examples/custom` shows a fingerprinter of your own doing the same. Policy rule API-R03.

### Fixed

- `openadr`: a target where none of the three probes could connect (refused, timed out, or refused by the dialer) is now a result with the dial error, "could not decide", instead of a `NoMatch` with a nil error ("not OpenADR").

---

## v0.5.1

**Date:** 2026-11-07
**Previous release:** v0.5.0

### Changed

- The bundled command-line tools are built on v0.5.0. Library code is the same as v0.5.0.

---

## v0.5.0

**Date:** 2026-11-07
**Previous release:** v0.4.0

### Changed

- `otprobe version` prints the organisation's one-line format: `otprobe 0.5.0 (tag v0.5.0, commit <full sha>, built <RFC 3339 UTC>, go1.26.3, linux/amd64)`. The version has no leading `v`; the `tag …,` part appears only for a release build; the commit is the full SHA. A build without release ldflags reports `dev` (the module version for `go install …@vX.Y.Z`; a pseudo-version or `+dirty` version is `dev`), the commit from the Go build information (`-dirty` for a modified tree) and `built unknown`.
- `otprobe version --format json` is one line with the keys `name`, `version`, `tag`, `commit`, `built`, `libraries`, `go`, `platform` in that order (`libraries`: the other OT Fabric `go-*` libraries the binary is built on, `[]` today; in text they follow `built …`) (was an indented object with `version`, `commit`, `buildDate`, `go`, `platform`). `--format table` (for example from `OTPROBE_OUTPUT_FORMAT=table`) prints the text line instead of failing.
- `make build` injects the full commit SHA and an RFC 3339 build date, and the version (without `v`) and tag only when HEAD is exactly on a tag; otherwise the binary reports `dev`.

### Added

- `otprobe version --json`, the same as `--format json`.
- Shell completion completes `version --format` and `--json`; a test fails when a flag that takes a value has no completion. The README has one Shell completion section for bash, zsh, fish and PowerShell.

The library is unchanged.

---

## v0.4.0

**Date:** 2026-11-07
**Previous release:** v0.3.1

### Breaking

- `otprobe` exit codes converge on the OT Fabric organisation table (engineering `standards/api-design.md`; [cmd/otprobe/docs/exitcodes.md](cmd/otprobe/docs/exitcodes.md)). Old → new:
  - interrupted by SIGINT/SIGTERM: `10` → `130`; the JSON error `kind` is `interrupted` (was `internal`), `code` still `context_canceled`.
  - every probe failed with an I/O error other than a refusal or timeout (connection reset, TLS handshake failure): `1` → `4` (`5` → `4` when the others timed out).
  - `--deadline` ended the scan before anything matched or answered: `1` → `5`.
  - every fingerprinter failed unexpectedly (a panic the engine reports): `1` → `10`.
  - text or `list` output that could not be written: the scan's outcome code (usually `0`) → `10`.
  - `0` success, `1` findings (no match), `2` usage, `3` invalid input, `4` transport, `5` timeout and `7` partial are otherwise unchanged.

### Changed

- `otprobe` takes its root context from `signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)` and passes it to every command.

---

## v0.3.1

**Date:** 2026-11-05
**Previous release:** v0.3.0

### Changed

- The bundled `otprobe` is built on v0.3.0: it detects and identifies KNXnet/IP, MQTT, Sparkplug B and CANopen (CiA 309-3 gateways), and lists and completes their slugs. Library code is the same as v0.3.0.
- `otprobe detect --tls` uses the library's TLS fingerprinting configuration (`internal/tlsx`, TLS 1.2 minimum, certificates not verified, as before).
- `--path` help now says what it does: the WebSocket path OCPP tries first (IEEE 2030.5 and OpenADR ignore it).

### Added

- `otprobe detect --canopen-node N` (1 to 127): the CANopen node whose identity is read through a CiA 309-3 gateway in `--identify` mode; out-of-range values exit 3 (`invalid_flag_combination`). Without it the gateway's default node is used, which CANopenNode does not set.

---

## v0.3.0

**Date:** 2026-11-05
**Previous release:** v0.2.2

### Added

- **KNXnet/IP** (`knx`, UDP and TCP 3671): DESCRIPTION_REQUEST with a route-back HPAI; identity from the description (friendly name, medium, individual address, serial, MAC, service families, Secure/Tunnelling v2/Routing variant). Validated against calimero-server and knxd.
- **MQTT** (`mqtt`, TCP/TLS 1883/8883): 3.1.1 CONNECT/CONNACK and PINGREQ, MQTT 5 retry on the standard ports; identify reads the MQTT 5 CONNACK properties and, when read-only probes are allowed, `$SYS/broker/version`. Validated against Mosquitto and HiveMQ CE.
- **Sparkplug B** (`sparkplugb`, read-only, refines MQTT): QoS 0 subscriptions to STATE and `spBv1.0` topics for a bounded window; reports host applications, groups, edge nodes, devices and NBIRTH metrics. Never publishes. Validated against Sparkplug host and edge references on both brokers.
- **CANopen** (`canopen`, CiA 309-3 ASCII gateways over TCP): `info version` with an echoed sequence number; identify reads the node's 0x1018/0x1000/0x1008/0x100A over SDO when read-only probes are allowed (`canopen.Config.Node`). Validated against CANopenNode canopend.
- `core.ProtocolKNX`, `ProtocolMQTT`, `ProtocolSparkplugB` and `ProtocolCANopen` (values 15 to 18).
- Interop suite: KNX, MQTT, Sparkplug B and CANopen adapters (CANopen needs a Linux Docker host with vcan); images pinned to the latest interop releases.

### Fixed

- An echo of the probe was taken for the protocol: Modbus (certain), EtherNet/IP, OPC UA, PROFINET and DNP3. EtherNet/IP was certain without the echoed sender context.
- UDP: one spoofed, empty, oversized or foreign datagram before the answer made BACnet, PROFINET, EtherNet/IP and KNX report no match. The exchange now waits for the real answer; a UDP service of another protocol costs one retransmission window.
- Windows: refused connections were never reported as refused (so `StopOnRefused` never fired), and oversized or ICMP-reset UDP reads aborted the exchange.
- OpenADR 2.0b: the registration POST did not send its body, so VTNs that read it were not detected.
- IEEE 2030.5: an endless or 16 MiB handshake flight was not bounded; a CCM_8 flight cut before ServerHelloDone scored high. ClientHello lengths wrapped for server names of 64 KiB or more; SNI is now sent only for host names of 1 to 253 octets.
- BACnet: an I-Am vendor ID wider than 32 bits was truncated.
- DNP3: `Frame` wrapped its length past 250 octets of user data (it now panics, as for any frame the probes cannot build).
- MMS: a calling or called TSEL over 241 octets in total produced a malformed COTP CR (Detect now returns a DetectError before dialling); BER lengths of 64 KiB or more were encoded wrongly.
- SunSpec: identify with base 0xFFFE wrapped to register 0; a cancellation between reads was reported as a clean no match.
- CAN: a version reply cut before its terminator scored high.
- IEC 104: `Framer(nil)` panicked.
- DNP3: identify against a peer that drips frames could take up to 32 timeouts; it is now bounded at 3 × the timeout, keeps what it read and says it was cut short.
- SunSpec and Sparkplug B: a direct `Detect` call with passive-only options (the zero `core.Options`) read registers or subscribed; they now send nothing unless read-only probes are allowed (the engine already skipped them).

### Changed

- **Go 1.26 or later** (CI: Go 1.26 and 1.27); `go fix` applied.
- The one TLS configuration that does not verify certificates is `internal/tlsx` (TLS 1.2 minimum, as before). SAST (gosec, opengrep) 60 findings to 1, which is that configuration, recorded as accepted risk.
- New chaos (`internal/chaos`), hostile-peer and safety-contract tests in every protocol package and in `e2e/`.
- The bundled command-line tools are built on v0.2.2.

---

## v0.2.2

**Date:** 2026-10-31
**Previous release:** v0.2.1

### Changed

- The bundled command-line tools are built on v0.2.1. Library code is the same as v0.2.1.

---

## v0.2.1

**Date:** 2026-10-31
**Previous release:** v0.2.0

### Changed

- Policy 1.2: build output in `bin/` and `release/`, a per-package coverage floor, and more tests and CI. No change in behaviour.

---

## v0.2.0

**Date:** 2026-10-30
**Previous release:** v0.1.0

### Changed

- **`cmd/otprobe` is now a nested module** (`github.com/otfabric/go-otfp/cmd/otprobe`,
  ADR-0009). The library's `go.mod` no longer requires cobra, so consumers stop
  inheriting it. Library import paths and the exported API are unchanged.
  - Release binaries are published as before.
  - Build from a checkout with `make build`, or `cd cmd/otprobe && go build .`.
  - `go install github.com/otfabric/go-otfp/cmd/otprobe@<version>` works up to
    v0.1.0 and not after it, while the nested module's `replace` is in place.

---

## v0.1.0

**Date:** 2026-10-27
**Previous release:** v0.0.3

### Summary

Complete rewrite of the library around a new engine and a transport-aware,
graded-confidence fingerprinting model, expanding coverage from 10 to 14 OT
protocols and adding read-only device identification. Still `v0.x` (pre-1.0);
the public API changed substantially — review before upgrading.

### Added

- **Four protocols:** SunSpec (on Modbus), OCPP (WebSocket), IEEE 2030.5
  (mutual-TLS shape + `/dcap`) and OpenADR (3 and 2.0b).
- **Identify mode** (`core.ModeIdentify`, `otprobe --identify`): each protocol's
  standard read-only identity request fills a structured `core.Identity`
  (vendor, product, model, version, serial, name, attributes).
- **UDP and TLS probing:** BACnet/IP and PROFINET are now fingerprinted over
  UDP (previously, incorrectly, over TCP), EtherNet/IP over both TCP and UDP
  ListIdentity, and any TCP probe can run over TLS via `Target.TLS` or
  `tls://`.
- **Graded confidence** on a shared scale, with inspectable `Evidence` and a
  stable `Fingerprint` signature per result; `Variant` distinguishes
  S7comm-plus, OCPP versions, OpenADR versions and the like.
- **Port-aware engine:** probes the target port's likely protocols first,
  early-stops on a confident match (while still running refinements such as
  SunSpec over Modbus), stops a TCP scan on a refused port, and supports
  parallel scanning, pacing and a conservative `SafeEngineConfig`.
- **`otprobe` rewrite:** `detect <target>` with schemes, a sweep of the
  well-known ports for a bare host (`--ports` for a list), `--identify`,
  `--safe`, `--protocol`/`--exclude`, `--path`, `--trace`, `--debug`; `list`,
  `version` and `completion bash|zsh|fish|powershell` (commands, flags and
  flag values: protocols, formats, networks, ports, schemes). Text output by
  default; `--format table|json` on every command, with a versioned JSON
  schema ([cmd/otprobe/docs/json-output.md](cmd/otprobe/docs/json-output.md)) and fatal errors as one
  JSON object. Exit codes follow the OT Fabric CLI convention: 0 detected, 1
  no match, 2 usage, 3 invalid input, 4 unreachable, 5 timeout, 7 partial, 10
  interrupted ([cmd/otprobe/docs/exitcodes.md](cmd/otprobe/docs/exitcodes.md)).
- **Examples:** runnable programs in `examples/` (quickstart, identify,
  sweep, custom fingerprinter, observability) that work offline against a
  demo device, `Example` functions for pkg.go.dev, and a CLI reference with
  real output for every protocol ([cmd/otprobe/docs/cli.md](cmd/otprobe/docs/cli.md)).
- **Bug-hunting test suite:** end-to-end fuzzing of every fingerprinter
  (`FuzzDetect`, checking the Fingerprinter contract on every result),
  hostile-server tests (silent, slow-drip, garbage, closing), concurrent use
  of one instance under `-race`, prompt-cancellation and goroutine-leak
  checks, a cross-protocol false-positive matrix, and `make stress`. Library
  coverage is 98% (every package ≥ 92%), and `make coverage` fails below 90%.
- **Interop suite** (`interop/`, build tag `interop`): detection and identity
  checked against 11 pinned, published reference servers of the `*-interop`
  suites, including both IEEE 2030.5 servers (GridAPPS-D, Envoy).
- **Generated CIP catalogue:** EtherNet/IP vendor and device-type names are
  generated from `go-ethernetip` (`internal/cmd/gencip`), keeping the library
  dependency-free.

### Changed

- New package layout: `core` (engine, registry, result model, typed errors),
  `internal/{wire,iso,mbap,httpx,fpx}`, one package per protocol, `cmd/otprobe`.
- `core.Protocol` is a slug-and-name type with text marshalling and aliases;
  numeric values are stable and append-only.
- Fingerprinters now declare themselves with `core.Info` (transport, ports,
  priority, intrusiveness, refines) and implement `Detect(ctx, target, opts)`.

### Fixed (found by the review and the bug-hunting suite)

- **Cancellation:** a scan cancelled before a step armed its deadline waited
  out the full timeout on every remaining step (the step's own deadline
  overrode the one set on cancellation); the scan's overall deadline did not
  cap per-operation timeouts.
- **Parallel engine:** an early stop cancelled refinements of the matched
  protocol (SunSpec after Modbus) and reported the probes it cancelled
  itself as error results.
- **BACnet identify:** all property reads shared one invoke ID, so a late or
  duplicated answer was taken for the next property (the object name read as
  the vendor name). Reads now use distinct invoke IDs and match answers by
  invoke ID and property; EtherNet/IP over UDP and PROFINET discard replies
  carrying another sender context or activity UUID.
- **HTTP-based probes** (OpenADR, OCPP, IEEE 2030.5) read only the first TCP
  segment, losing bodies sent separately, chunked or close-delimited.
- **OPC UA identify** sent a zero RequestHeader timestamp, which open62541
  (correctly) refuses with BadInvalidTimestamp.
- **Contract:** OCPP, SunSpec and CAN returned an error for a reply that is
  merely not their protocol (a close, garbage, a Modbus mismatch); DNP3 kept
  reading after a malformed frame and waited out the timeout; a short reply
  to a length-framed probe cost the whole timeout instead of an idle gap.
- **OpenADR** was skipped by `--safe` although its OpenADR 3 probes are
  passive GETs; it is passive now, with the 2.0b POST gated on read-only.
- **CLI:** `otprobe detect <host>` without a port, documented as a sweep,
  failed; `-o json` usage errors were rendered as text.
- **IEEE 2030.5:** a server offering only CCM_8 (GridAPPS-D) was never
  recognised: the probe matched an error text that only a Go *server*
  produces. The fingerprinter now sends its own TLS 1.2 ClientHello and
  reads the server's flight (chosen suite, certificate, certificate
  request), and detects GridAPPS-D and Envoy.
- **BACnet:** SimpleACK replies lost their invoke ID and were discarded.
- **S7comm:** when every TSAP attempt was closed by the peer, the probe went
  on with the last, closed session and reported a false ISO-on-TCP hint.

### Removed

- The vendored Wireshark dissector sources (`wireshark/`, GPL-licensed) are no
  longer part of the module; the protocol references live in `FINGERPRINTS.md`.

---

## v0.0.3

**Date:** 2026-07-30
**Previous release:** v0.0.2

## Summary

Patch release: MIT open-source hygiene, fix docs/code mismatches, wire typed
detection errors into detectors, and harden the Makefile coverage target.
Still `v0.0.x` (pre-1.0).

## Changes

### License & open-source hygiene

- **LICENSE** — Normalized copyright to `Copyright (c) 2026 OT Fabric` (was personal name); standard MIT text retained.
- **SPDX headers** — Added `// SPDX-License-Identifier: MIT` to all first-party `.go` source files (55 files).
- **README** — License section normalized to point at [LICENSE](./LICENSE).
- **README badges** — Standardized block: Go `1.23+` (from `go.mod`), pkg.go.dev, License, CI, Codecov (tokenless `codecov.io/gh/...`), Release (`label=release`). Removed Go Report Card (service unmaintained).

### Fixed

- **README CI badge** — image URL pointed at `otfp/modbus`; now `otfabric/go-otfp`.
- **`DefaultEngineConfig` docs** — `Parallel` default documented as `false` (matches code / CLI).
- **Makefile `coverage`** — define `TEST_PKGS` (all packages except `/cmd/`) so coverage no longer expands to an empty package list.

### Added

- **`core.ClassifyDial` / `ClassifyIO`** — map dial and send/receive failures to `TimeoutError`, `ConnectionError`, or `DetectError`.
- All protocol detectors now return those typed errors instead of bare `fmt.Errorf` wrappers (so `otprobe` JSON classification and `errors.As` work).
- **Makefile `vuln`** — `govulncheck ./...`, included in `make check`.
- **Makefile** — `GOWORK=off` so a parent `go.work` that omits this module does not break checks.

### Documentation

- **Observer** — clarified as scan progress/audit callbacks, not request metrics (README, API.md, godoc).
- **Stability** — `v0.0.x` pre-1.0 note in README and this file.
- **Errors** — document classifier helpers; note `InvalidResponseError` remains optional (detectors prefer `NoMatch` for protocol mismatches).
- **README** — table of contents; short **Project structure** summary; Architecture tree refreshed (`classify.go`, `wireshark/`, removed stale `version.txt`).
- **ERRORS.md** — Short error taxonomy: no-match `Result` vs typed transport/detection errors; classifier helpers; CLI JSON type mapping.

---

## v0.0.2

**Date:** 2026-03-24
**Previous release:** v0.0.1

### Summary

Module rename, build system overhaul, and adoption of shared CI/release workflows.

### Changes

**Module rename**
- Renamed Go module from `github.com/otfabric/otfp` to `github.com/otfabric/go-otfp` across all packages, imports, and documentation.

**Build-time version injection**
- Replaced `version.txt`-based versioning with compile-time ldflags (`-X main.version`, `-X main.tag`, `-X main.commit`, `-X main.buildDate`).
- Removed `cmd/otprobe/version.txt`.
- Updated `BuildInfo` struct: replaced `Branch`, `Revision`, and `BuildUser` fields with `Tag` and `Commit` to align with the shared release workflow.

**CI/CD**
- Migrated CI workflow to reusable `otfabric/.github/.github/workflows/go-ci.yml@v2` with multi-version Go matrix (1.23–1.26) and Codecov integration.
- Migrated release workflow to reusable `go-package-release.yml@v2` and `go-binary-release.yml@v2`, replacing the monolithic inline release job.

**Makefile**
- Restructured targets: separated `fmt`, `lint` (staticcheck), `lint-ci` (golangci-lint), and added `coverage`/`cover` targets.
- Version variables now derived from `git describe` and `git rev-parse` instead of `version.txt`.
- Binary output directory remains `./bin/`.

**Go version**
- Lowered minimum Go version from 1.25 to 1.23.

**Documentation**
- Updated README badges, install commands, and code examples to reflect the new module path.

---

## v0.0.1

**Date:** 2026-03-12
**Previous release:** N/A

## Summary

- Initial release
