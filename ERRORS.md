# Errors

go-otfp separates *"this endpoint does not speak the protocol"* from
*"detection could not reach a verdict"*. The first is an ordinary non-match
result; the second is a typed error.

## Result vs. error

`Fingerprinter.Detect` and `Engine.Detect` return `(Result, error)`:

| Outcome | `Matched` | `Confidence` | `error` / `Result.Error` |
|---|---|---|---|
| identified | true | ≥ `MatchThreshold` | nil |
| a hint | false | in (0, threshold) | nil |
| not this protocol | false | 0 | nil |
| could not decide | false | 0 | a typed error below |
| refused: nothing sent | false | 0 | `*RefusedError` (since v0.11.0) |

In a `Report`, a per-protocol failure never fails the whole scan: it is
recorded in that result's `Error` field, and `Scan` itself returns an error
only for an invalid target or when no fingerprinter applies
(`ErrNoFingerprinters`). An engine without a registry (the zero `Engine`,
`NewEngine(nil, …)`) has no fingerprinters: `Scan` returns
`ErrNoFingerprinters`, `Detect` a `*ProtocolNotFoundError`.

An invalid target is: an empty `Host` or one with a space, a control
character or `/`; a `Port` outside 1..65535; a negative `Timeout`; an unknown
`Network`; TLS on UDP; a `Path` that does not start with `/` or holds a
space or a control character.

A fingerprinter's error is **always a transport error** — `TimeoutError`,
`ConnectionError` or `DetectError` — or a `RefusedError` from its `Dialer`. A peer that closes the connection, sends
garbage or a reply that does not frame as the protocol is a NoMatch with a
nil error, never an error: it was reachable and is simply not this protocol.
The end-to-end fuzz targets and the hostile-server tests enforce this for
every built-in fingerprinter.

## Typed errors

All wrap an underlying cause (`errors.As` / `Unwrap` work) and name the
protocol and, where relevant, the address and operation.

- **`TimeoutError`** — a dial, write or read exceeded its deadline. `Op` is
  `"dial"`, `"write"`, `"read"` or `"tls"`. It matches
  `context.DeadlineExceeded` with `errors.Is`, whether the scan's context or
  the target's own `Timeout` ended the operation, so one test covers every
  timeout of a probe.
- **`ConnectionError`** — a dial failed for a reason other than a timeout
  (refused, unreachable, reset, name resolution). `Refused()` reports an
  actively refused connection — nothing listens there — which ends a TCP
  scan when `StopOnRefused` is set.
- **`DetectError`** — an I/O failure during an exchange that is neither a
  timeout nor a refusal, with the failing `Op`. It is also how a probe that
  was not made, or not completed, reports why; these `Op` values name the
  cases, and nothing was sent for the first two:
  - `"request"`: the target's `Host`, or the path of the OCPP request
    (`Target.Path`, `ocpp.Config.Path`), cannot be one Host header value or
    one request line. Returned by the OCPP, OpenADR and IEEE 2030.5
    fingerprinters called directly; through the engine `Validate` refuses
    the target first.
  - `"startdt"`: `iec104.Fingerprinter.StartDT` is set and the scan allows
    passive probes only.
  - `"read"` with the cause "no answer among 64 datagrams": a UDP round trip
    read 64 datagrams that were not its answer.
  - `"observer"`: the audit gate, `Observer.OnStart`, did not return
    normally, and the probe was not sent; the cause names the method. Since
    v0.14.0 no other observer gives a probe an error (`OnResult` and the
    `Logger` only observe; since v0.15.0 no probe waits for them), and
    `"logger"` no longer occurs.
  - `"detect"`: the fingerprinter itself did not return normally.

  A callback, a `Dialer` or a fingerprinter that called `runtime.Goexit`
  (since v0.11.0 the probe's goroutine is the engine's, and only it ends)
  has a cause that matches `ErrCallbackExited` with `errors.Is`; for
  `"detect"` the cause names the fingerprinter, or a `Dialer` it called (a
  `Logger` a fingerprinter calls through `Options.Logger` only queues, since
  v0.15.0).

  Since v0.12.0, when the probe's context ends while application code of the
  probe runs, the engine stops waiting for it: the operation names the step
  (`"observer"` for the audit gate, `"detect"`; earlier releases also
  `"logger"` and `"onprobe"`; a pending `Authorize` refuses instead) and the cause matches
  both `ErrAbandoned` and the context's error (`context.Canceled` or
  `context.DeadlineExceeded`) with `errors.Is`. What the abandoned code
  returns later is not reported.
- **`RefusedError`** — a decision refused a probe, or one connection of it,
  before anything was sent on it (since v0.11.0). It matches `ErrRefused`
  with `errors.Is`, and `Unwrap` returns the decision's error. `By` names
  the decision:
  - `"authorize"`: `EngineConfig.Authorize` returned an error (wrapped), or
    did not return normally (a panic; `runtime.Goexit`, `ErrCallbackExited`),
    or had not allowed the probe when its context ended, also when it
    allowed afterwards (`ErrLateDecision`, together with the context's
    error: `errors.Is(err, context.Canceled)` or
    `context.DeadlineExceeded`);
  - `"dialer"`: the `Dialer` returned an error that wraps `ErrRefused`;
  - `"intrusiveness"`: `Engine.Detect` of a fingerprinter graded above
    `MaxIntrusiveness`;
  - `"capacity"`: `EngineConfig.MaxAbandoned` abandoned calls of the engine
    are still running; the cause is `ErrCapacity`, and no application code
    was called for the probe (since v0.12.0).

  A refusal is not a connection failure: `StopOnRefused` does not stop on
  it, and the CLI does not use the decision points.
- **`InvalidResponseError`** — a reply that was recognisably the protocol but
  malformed. Fingerprinters use it only where the distinction matters; most
  wrong replies are a plain non-match.
- **`ProtocolNotFoundError`** — `Engine.Detect` was asked for a protocol with
  no registered fingerprinter (for the target's transport).
- **`ErrNoFingerprinters`** — `Scan` found no applicable fingerprinter.
- `Registry.Register` returns a plain error for a nil fingerprinter, a nil
  registry, an invalid protocol or a protocol and network already
  registered.

## Protocol package errors

- **`mqtt.NotConnackError`** — returned by `mqtt.Client.Connect` when the
  reply to a CONNECT is not a valid CONNACK for the requested level. `Reply`
  holds the bytes that arrived and `Err` (also `Unwrap`) why they are not a
  CONNACK. The MQTT fingerprinter consumes it to score MQTT-shaped replies
  and reports a `no CONNACK` result instead of returning it.

## Classifying transport failures

Fingerprinter authors do not build these by hand. `wire.Session` classifies
its own I/O, and the helpers `core.ClassifyDial(protocol, addr, err)` and
`core.ClassifyIO(protocol, addr, op, err)` map a raw error to the right type.
`core.IsTimeout(err)` reports whether an error is a deadline/timeout.

A custom `Dialer`'s error goes through `core.ClassifyDial` like any dial
failure: an error that wraps `ErrRefused` becomes `*RefusedError` (one that
is a `*RefusedError` stays as it is), a timeout `*TimeoutError`, anything
else `*ConnectionError`, and all wrap it, so `errors.Is` / `errors.As` reach,
for example, an allowlist's refusal. A `Dialer` that returns neither a
connection nor an error fails with `dialer returned no connection`; one
that returns a connection after the context ended has it closed, and the
dial fails with the context's error.

## In the CLI

`otprobe` maps the outcome to an exit code — `0` detected, `1` no match,
`2` usage, `3` invalid input, `4` unreachable, `5` timeout, `7` partial,
`10` internal, `130` interrupted — and renders fatal errors as one `error:` line,
or one JSON `error` object with `--format json`. See
[cmd/otprobe/docs/exitcodes.md](cmd/otprobe/docs/exitcodes.md).
