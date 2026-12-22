# API reference — `github.com/otfabric/go-otfp`

> Go ≥ 1.26 · standard-library core · the CLI adds [cobra](https://github.com/spf13/cobra).

Complete reference for the exported API. The authoritative, always-current
reference is [pkg.go.dev](https://pkg.go.dev/github.com/otfabric/go-otfp).

## Package `otfp` (root)

```go
import otfp "github.com/otfabric/go-otfp"
```

| Function | Signature | Description |
|---|---|---|
| `Fingerprinters` | `() []core.Fingerprinter` | A fresh instance of every built-in fingerprinter (EtherNet/IP over both TCP and UDP). |
| `DefaultRegistry` | `() *core.Registry` | A registry pre-loaded with every built-in fingerprinter. |
| `NewEngine` | `(core.EngineConfig) *core.Engine` | An engine over `DefaultRegistry`. |
| `DefaultEngine` | `() *core.Engine` | `NewEngine(core.DefaultEngineConfig())`. |

## Package `core`

```go
import "github.com/otfabric/go-otfp/core"
```

### Protocol & Network

```go
type Protocol uint8   // ProtocolModbus, ProtocolMMS, … ProtocolOpenADR
type Network  uint8   // TCP, UDP
```

`Protocol`: `String()` (human name), `Slug()` (stable machine id, e.g.
`"modbus"`), `IsValid()`, `MarshalText`/`UnmarshalText`. `ParseProtocol(s)`
accepts a slug, a name or a common alias (`"s7"`, `"ethernetip"`,
`"2030.5"`, …), case-insensitively. `AllProtocols()` returns every known
protocol. `Network`: `String()`, text marshalling, `ParseNetwork`.

### Target

```go
type Target struct {
	Host    string       // IP or host name; no space, control character or "/"
	Port    int          // 1..65535
	Network Network       // zero value TCP
	Timeout time.Duration // per-operation; zero → DefaultTimeout (3s)
	TLS     *tls.Config  // non-nil runs TCP probes over TLS
	Path    string       // overrides the first HTTP/WebSocket path; starts with "/", no space or control character
}
```

`Addr()`, `String()` (`tcp://host:port`, `+tls`), `EffectiveTimeout()`,
`Validate()`. `ParseTarget("[scheme://]host:port")` accepts the schemes
`tcp`, `udp` and `tls`.

`Validate` (and so `ParseTarget`, `Engine.Scan` and `Engine.Detect`) refuses
an empty `Host` or one that holds a space, a control character or `/`, a
`Port` outside 1..65535, a negative `Timeout`, an unknown `Network`, TLS on
UDP, and a `Path` that does not start with `/` or holds a space or a control
character. `Host` and `Path` are sent in a Host header and a request line by
the web fingerprinters; `Path` is sent as it is, percent-encoded where
needed, and may carry a query.

### Confidence, Identity, Fingerprint, Result

```go
type Confidence float64 // ConfidenceNone/Low/Medium/High/Certain; MatchThreshold = 0.5
```
`Valid()`, `IsHigh(threshold)`, `Clamp()`.

```go
type Identity struct {
	Vendor, VendorID, Product, Model, Version, Serial, Name string
	Attributes map[string]string
}
```
`IsZero()`, `Set(key, value)` (ignores empty values), `String()` (one-line
summary).

```go
type Fingerprint struct { ID, Signature string; Metadata map[string]string }
type Exchange   struct { Label string; Probe, Response []byte }

type Result struct {
	Protocol    Protocol
	Matched     bool
	Confidence  Confidence
	Variant     string        // "S7comm-plus", "OCPP 2.0.1", …
	Details     string
	Evidence    []string      // checks that passed, in order
	Identity    *Identity     // identify mode
	Fingerprint *Fingerprint
	Error       error         // why detection could not decide
	DetectionID string
	Timestamp   time.Time
	Duration    time.Duration
	Exchanges   []Exchange    // raw probe/response pairs when tracing
}
```
`String()`, `ErrorString()`. Constructors `NoMatch`, `Match`, `ErrorResult`
and the chainable `WithEvidence`, `WithIdentity`, `WithFingerprint`,
`WithExchanges` are used by fingerprinter implementations.

The strings of a result from a built-in fingerprinter are text: graphic
characters only, at most 4096 runes each ([SECURITY.md](SECURITY.md)).
`Exchanges` is bounded: per connection of a fingerprinter at most 256
exchanges and 4 MiB of probes and responses, followed by one entry without
octets whose label counts what was left out.

### Fingerprinter

```go
type Mode uint8            // ModeDetect, ModeIdentify
type Intrusiveness uint8   // Passive, ReadOnly
type Options struct { Mode Mode; Trace bool; Logger Logger; MaxIntrusiveness Intrusiveness; Dialer Dialer }

type Dialer func(ctx context.Context, network, addr string) (net.Conn, error)
func (Options) Dial(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error)
func (Options) Note(Anomaly)   // counts an anomaly in the probe's facts (OnProbe)
func (Options) AfterFunc(ctx context.Context, bound time.Duration, f func()) (stop func() bool) // v0.14.0: counted context.AfterFunc

type Info struct {
	Protocol      Protocol
	Network       Network
	Ports         []int
	Priority      int
	Intrusiveness Intrusiveness
	Refines       Protocol  // e.g. SunSpec refines Modbus
	Description   string
}

type Fingerprinter interface {
	Info() Info
	Detect(ctx context.Context, target Target, opts Options) (Result, error)
}
```

A `Detect` returns a non-nil error only when detection could not decide (the
endpoint was unreachable or timed out); a reply that is merely *not this
protocol* is a `NoMatch` result with a nil error. Implementations must be
safe for concurrent use and must never panic (the engine recovers panics
anyway).

`Options.Dial` opens every connection of a fingerprinter, TCP and UDP: with
`Options.Dialer`, or, when it is nil, with a `net.Dialer` bounded by the
timeout. A custom `Dialer` gets network `"tcp"` or `"udp"`, `host:port`, and
a context carrying the timeout, which it should honour; the context is
cancelled once `Dial` returns. Like `net.Dialer`, it returns a non-nil
connection exactly when the error is nil: no connection and no error fails
the dial, and a connection returned together with an error is closed. The
built-in fingerprinters all dial through it; a fingerprinter of your own
should too (`examples/custom`), so that the caller's `Dialer` covers it. A
connection the `Dialer` returns after the context ended is closed and `Dial`
fails with the context's error. A `Dialer` refuses a destination with an
error that wraps `ErrRefused`; `ClassifyDial` makes it a `*RefusedError`.

### Registry

```go
func NewRegistry() *Registry
func (*Registry) Register(Fingerprinter) error
func (*Registry) MustRegister(...Fingerprinter) *Registry
func (*Registry) Get(Protocol, Network) Fingerprinter
func (*Registry) All() []Fingerprinter
func (*Registry) Protocols() []Protocol
func (*Registry) Plan(Target) []Fingerprinter   // port-ordered
```

The zero `Registry` is empty and ready to use. `Register` returns an error
for a nil fingerprinter; a nil `*Registry` holds nothing and refuses
`Register`.

### Engine

```go
type EngineConfig struct {
	Mode                    Mode
	Trace                   bool
	Protocols, Exclude      []Protocol
	MaxIntrusiveness        Intrusiveness
	LikelyOnly              bool
	EarlyStop               bool
	HighConfidenceThreshold Confidence
	StopOnRefused           bool
	Parallel                bool
	MaxConcurrency          int
	MinInterval             time.Duration
	Dialer                  Dialer        // nil: net.Dialer; passed to every fingerprinter's Options
	Observer                Observer        // OnStart: the audit gate; OnResult: observes (the lane)
	Logger                  Logger          // observes (the lane)
	Authorize               Authorizer      // v0.11.0: decides each probe before it is sent
	OnProbe                 func(ProbeFact) // v0.11.0: typed facts of every probe; v0.15.0: on the lane, not waited for
	MaxAbandoned            int             // v0.12.0: abandoned calls of each category before new probes are refused (probes) or observations dropped (observations)
	ProbeTimeout            time.Duration   // v0.14.0: the engine's bound of one probe; 0: DefaultProbeTimeoutFactor × Target.EffectiveTimeout(); never disabled
}
func DefaultEngineConfig() EngineConfig  // early stop, stop on refused, read-only
func SafeEngineConfig() EngineConfig     // + passive only, likely-first, 250ms pacing

type Engine struct{ /* … */ }
func NewEngine(*Registry, EngineConfig) *Engine
func (*Engine) Scan(ctx, Target) (Report, error)
func (*Engine) Detect(ctx, Target, Protocol) (Result, error)
func (*Engine) Plan(Target) ([]Probe, error)   // v0.11.0: the probes Scan considers; sends nothing
func (*Engine) Config() EngineConfig
func (*Engine) Stats() EngineStats              // v0.12.0
func (*Engine) Flush(ctx) error                 // v0.15.0: waits for the observations queued before it
const ObservationQueue = 1024                   // v0.15.0: observations the lane holds before it drops (and 1 MiB of log text, 32 MiB of exchanges for OnResult)

type EngineStats struct {                       // v0.12.0
	Abandoned                       int    // calls stopped waiting for, still running, both categories
	AbandonedObservations           int    // v0.14.0: of Abandoned, OnProbe, Observer.OnResult and the Logger
	AbandonedTotal                  uint64 // v0.17.0: every call that ever counted in Abandoned (only grows)
	AbandonedObservationsTotal      uint64 // v0.17.0: of AbandonedTotal, the observations
	RefusedAtCapacity, DroppedFacts uint64
	DroppedObservations             uint64 // v0.15.0: log lines and OnResult calls dropped
	RecoveredPanics                 uint64 // error methods that panicked while a scan inspected them
	ExitedErrorMethods              uint64 // v0.13.0: error methods that called runtime.Goexit
	FailedObservations              uint64 // v0.14.0: OnResult and Logger calls that panicked or called runtime.Goexit; v0.15.0: OnProbe too
	FailedGates                     uint64 // v0.15.0: probes not sent because Observer.OnStart failed or was abandoned
}
const DefaultMaxAbandoned = 64                  // v0.12.0
const DefaultProbeTimeoutFactor = 10            // v0.14.0

type Report struct {
	Target     Target
	StartedAt, FinishedAt time.Time
	Duration   time.Duration
	Results    []Result
	Best       Result
}
func (Report) Matches() []Result
```

`Scan` returns an error only for an invalid target or when no fingerprinter
applies (`ErrNoFingerprinters`); per-protocol failures are in `Results`.
With `Parallel` and `EarlyStop`, the probes the early stop cancelled are not
in `Results`, whatever they returned.

`Detect` names its protocol: `Protocols`, `Exclude` and `LikelyOnly` do not
apply to it, `MaxIntrusiveness` and `Authorize` do. A fingerprinter graded
above `MaxIntrusiveness` is not called; its result's `Error` is a
`*RefusedError` (since v0.11.0).

Each probe runs on a goroutine of the engine's own, also in a sequential
scan, which waits for it: a fingerprinter or a callback that calls
`runtime.Goexit` ends that goroutine only.

The engine waits for application code of a probe (the fingerprinter, a
`Dialer`, `Observer.OnStart`, `Authorize`, the methods of the probe's
error) only until
the probe's context ends (since v0.12.0) or the probe's bound passes (since
v0.14.0): `EngineConfig.ProbeTimeout`, by default `DefaultProbeTimeoutFactor`
times the target's per-operation timeout. The bound holds whatever the
scan's context, `context.Background()` included, and no value disables it.
`Scan` and `Detect` then return, and the probe's result is an error that
wraps `ErrAbandoned` and the context's error (`context.DeadlineExceeded` at
the bound; a pending `Authorize` refuses, `ErrLateDecision`), unless the
result was already settled. Code still running is abandoned: it is not
interrupted, nothing it returns later is reported, and it counts in
`Stats().Abandoned` until it returns; `AbandonedTotal` keeps every such
call for good (since v0.17.0). Abandoned calls are counted in three
categories with a budget of `MaxAbandoned` each: probes and decisions, at
whose bound new probes are refused at once, without calling any
application code (`RefusedByCapacity`, `ErrCapacity`); the `OnProbe`
facts (since v0.19.0); and the other observations (`Observer.OnResult`,
the `Logger`). The engine waits for neither of the last two (since
v0.15.0): their lane abandons one at the target's per-operation timeout,
and at their bound drops and counts them; nothing is refused for them. A probe whose context ended
before it started is not started.

Observations go through two lanes per engine (one from v0.15.0 to
v0.18.1): the `OnProbe` facts through one, and through the other
`Observer.OnResult`, the engine's log lines and the lines a fingerprinter logs through `Options.Logger`, which formats them on its
own goroutine, cuts them to 4096 octets and queues them (the
application's `Logger` receives them as `"%s"` and the line; a
`NewSlogLogger` line at a level its handler is not enabled for is not
formatted, since v0.16.0). A goroutine of each lane's own delivers its
observations in order, one at a time; adding never waits. `OnProbe` can run
at the same time as `OnResult` or the `Logger`. A lane holds
`ObservationQueue` observations, and that of lines and results 1 MiB of
log text and 32 MiB of the
exchanges (`Result.Exchanges`) of the results it holds for
`Observer.OnResult`, the one being delivered included (since v0.18.0);
past that, or while `MaxAbandoned`
observations are abandoned, an observation is dropped and counted
(`DroppedFacts`, `DroppedObservations`). The facts of the audit trail
(allowed, refused, finished) keep a quarter of their lane that other facts
cannot take, and their losses also count in `DroppedSecurityFacts`
([OBSERVABILITY.md](OBSERVABILITY.md#security-event-capacity)). The engine's line about a result
holds only what `Result.String` shows. A delivery that panics or calls
`runtime.Goexit` is counted (`FailedObservations`). Observations can
arrive after `Scan` returned: `Engine.Flush(ctx)` waits until those
queued before it were delivered, abandoned or dropped, or until ctx ends.

`Fingerprinter.Info` is called once, by `Registry.Register`; the engine and
the registry go by what it returned and never call it again (since
v0.14.0). `Observer.OnStart` is the audit gate, and since v0.15.0 only
that: the probe waits for it, and when it panics, calls `runtime.Goexit` or
is abandoned, the fingerprinter is not called (`FailedGates`). For
progress use `OnProbe`. `Observer.OnResult` and the `Logger` only observe:
they are queued once the result is settled and the scan has decided
whether it stops, and one that panics, calls `runtime.Goexit` or blocks
changes no result, no early stop and no probe sent (since v0.15.0; v0.14.0
claimed it); it is counted (`FailedObservations`,
`AbandonedObservations`).

A scan inspects each probe's error (`StopOnRefused`) on the probe's
goroutine, sequential and parallel scans alike (v0.13.0), once the result
is settled and before the observers are queued (v0.14.0).
A method of that error that blocks is abandoned when the probe's context
ends and counted like any other call; the probe's result is the one it had
settled. One that panics is recovered, counted (`RecoveredPanics`) and
queued for the `Logger` with its stack; one that calls `runtime.Goexit` is
counted (`ExitedErrorMethods`). In each case the result is kept and the
probe does not stop the scan. `Detect` does not inspect the error.

### Decision point and facts

```go
type Probe struct {
	Scan, DetectionID string  // keys; empty in Plan's result
	Target            Target
	Protocol          Protocol
	Mode              Mode
	Intrusiveness, MaxIntrusiveness Intrusiveness
	Description       string
}
type Authorizer func(ctx context.Context, p Probe) error

type RefusedError struct { Protocol Protocol; Addr, By string; Err error } // Is(ErrRefused)
const RefusedByAuthorize, RefusedByDialer, RefusedByIntrusiveness = "authorize", "dialer", "intrusiveness"
const RefusedByCapacity = "capacity"            // v0.12.0
var ErrRefused, ErrCallbackExited, ErrLateDecision error
var ErrAbandoned, ErrCapacity error             // v0.12.0

type ProbeStage uint8   // ProbeSkipped, ProbeRefused, ProbeStarted, ProbeFinished, ProbeWithdrawn
type SkipReason uint8   // SkipNotSelected, SkipIntrusiveness, SkipNotLikely, SkipEarlyStop, SkipPortRefused, SkipCancelled
type ProbeFact struct {
	Stage       ProbeStage
	Scan, DetectionID string
	Target      Target
	Protocol    Protocol
	Skip        SkipReason
	Err         error
	Matched     bool
	Confidence  Confidence
	Duration    time.Duration
	Counts      ProbeCounts
}
type ProbeCounts struct {
	Connections                              int
	Written, Read                            uint64
	Discarded, StrayLimit, ReadLimit, TraceLimit int
}
type Anomaly uint8      // AnomalyDiscarded, AnomalyStrayLimit, AnomalyReadLimit, AnomalyTraceLimit
```

`Authorize` is asked for every probe of `Scan` and `Detect`, after the
engine's own selection and before the fingerprinter is called: nil allows,
an error refuses, and so do a panic, `runtime.Goexit`, and an allow after the
probe's context ended (`ErrLateDecision`). It runs on a goroutine of its own;
when the context ends before it returns, the probe is refused without
waiting. A refused probe sends nothing; its result's `Error` is a
`*RefusedError` wrapping the decision's error, it gets `OnResult` but no
`OnStart`, and the scan goes on. See [SECURITY.md](SECURITY.md#decision-points)
for what a decision grants.

`OnProbe` receives the facts of every probe, keyed by `Scan` and
`DetectionID`, on a lane of their own (since v0.19.0); a panic or `runtime.Goexit` in it
is counted, and unset it costs nothing. No probe waits for it (since
v0.15.0), so facts may arrive after `Scan` returns. See [OBSERVABILITY.md](OBSERVABILITY.md#probe-facts).

An engine keeps no state between scans and has nothing to close. The zero
`Engine`, a nil `*Engine` and an engine over a nil registry have no
fingerprinters: `Scan` returns `ErrNoFingerprinters` and `Detect` a
`*ProtocolNotFoundError`.

### Ownership

What crosses the API belongs to one side, and the library keeps to it:

| Value | Mode |
|---|---|
| `EngineConfig.Protocols`, `Exclude` given to `NewEngine` | owned by the engine: copied; the caller keeps its slices |
| The result of `Engine.Config()` | owned by the caller: a copy, slices included |
| `Config` slices given to a `NewWithConfig` (`sunspec.Config.Bases`, `s7.Config.CalledTSAPs`, `dnp3.Config.Outstations`, `mms.Config.CallingTSEL` and `CalledTSEL`) | owned by the fingerprinter: copied |
| `sunspec.DefaultBases`, `sparkplugb.Filters` | read when a fingerprinter is constructed (`New`, `NewWithConfig`) and copied then; change them, if at all, before constructing fingerprinters and not while one is constructed. A `sparkplugb.Fingerprinter` that was not made by `New` copies `Filters` at the start of each `Detect` |
| `iec104.Framer`, `dnp3.Framer` | variables for compatibility, not to be assigned; the fingerprinters do not read them |
| `Report`, `Result`, `Identity`, `Fingerprint`, `Exchange` returned by a scan | owned by the caller |
| `Registry.All()`, `Plan()`, `Protocols()` | owned by the caller: new slices; the fingerprinters in them are shared |
| `Registry`, `Dialer`, `Observer`, `Logger`, `Authorize`, `OnProbe`, a `Fingerprinter` given to the engine | shared: used by the engine for as long as it is used, from several goroutines with `Parallel`; they must be safe for that |
| `Target.TLS` | shared and not modified: a fingerprinter works on a clone |
| `Probe` given to `Authorize`, `ProbeFact` given to `OnProbe` | values: changing them changes nothing; `Target.TLS` and `ProbeFact.Err` are shared |
| The input of `iec104.Parse`, `mqtt.ParsePacket`, `mqtt.ParsePublish`, `mqtt.ParseSuback` | borrowed: `APDU.ASDU`, `Packet.Body`, `Publish.Payload` and the SUBACK codes are parts of the input, valid for as long as the caller leaves the input unchanged; `Publish.Topic` is a copy |
| `dnp3.ParseHeader` | `Header.Data` is owned by the caller: a copy |

### Observer, Logger, errors

```go
type Observer interface { OnStart(Protocol, Target); OnResult(Result) }
type Logger interface {
	Debugf(format string, args ...any)
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
	Errorf(format string, args ...any)
}
func NopLogger() Logger
func NewSlogLogger(slog.Handler) Logger
```

`OnStart` runs on the goroutine of its probe, `OnResult` and the `Logger`
on the observation lane, with no lock of the engine held: they may call
the engine, and they may cancel the scan's context (from `OnResult` that
ends the scan at its next check, not necessarily before the next probe).
A slow `OnStart` delays its own probe only; a slow observer delays only
later observations. An `OnStart` that does not return normally ends its
probe with a `*DetectError` of operation `observer` (for `runtime.Goexit`
it wraps `ErrCallbackExited`, and `OnResult` is not called), and the
fingerprinter is not run. An `OnResult` or `Logger` call that does not
return normally is counted and changes nothing (since v0.14.0). The scan
goes on.

Typed errors: `DetectError`, `TimeoutError`, `ConnectionError`
(`Refused()`), `RefusedError`, `InvalidResponseError`, `ProtocolNotFoundError`,
and the sentinels `ErrNoFingerprinters`, `ErrRefused`, `ErrCallbackExited`,
`ErrLateDecision`, `ErrAbandoned` and `ErrCapacity`. `ClassifyDial` and `ClassifyIO` map transport
failures to them; `IsTimeout(err)` reports deadline errors, and every
`*TimeoutError` matches `context.DeadlineExceeded` with `errors.Is`. See
[ERRORS.md](ERRORS.md).

## Protocol packages

Each `protocols/<name>` package exports `New() *Fingerprinter` (and, for
EtherNet/IP, `NewUDP()`); several expose a `Config` and `NewWithConfig` for
tuning addresses, TSAPs, unit IDs or paths. See the package docs on
pkg.go.dev and [FINGERPRINTS.md](FINGERPRINTS.md).

`iec104.Fingerprinter` has two fields: `Window`, and `StartDT`, which makes
identify mode start data transfer at the station (STARTDT, one
acknowledgement, STOPDT). `StartDT` is off by default, needs
`MaxIntrusiveness` `ReadOnly`, and makes `Detect` return a `*DetectError` of
operation `startdt` without connecting when the scan allows passive probes
only. `iec104.MaxAPDUs` (256) bounds the APDUs read in its window.

`mqtt.Client` is a session for one goroutine. `Close` may be called more
than once: the first call returns the connection's close error, a later one
returns nil. After `Close` its operations fail with a `*DetectError` that
matches `net.ErrClosed`.

## CLI — `otprobe`

`otprobe detect <target>` (a `host:port`, a `tcp://`/`udp://`/`tls://` URL, or
a bare host to sweep its well-known ports), `otprobe list`, `otprobe version`
and `otprobe completion bash|zsh|fish|powershell`. Text is the default output;
`-o table` and `-o json` are available on every command. Exit codes: 0
detected, 1 no match, 2 usage, 3 invalid input, 4 unreachable, 5 timeout, 7
partial, 10 internal, 130 interrupted. See [cmd/otprobe/docs/cli.md](cmd/otprobe/docs/cli.md),
[cmd/otprobe/docs/exitcodes.md](cmd/otprobe/docs/exitcodes.md) and
[cmd/otprobe/docs/json-output.md](cmd/otprobe/docs/json-output.md).
