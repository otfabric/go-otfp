// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	otfp "github.com/otfabric/go-otfp"
	"github.com/otfabric/go-otfp/cmd/otprobe/internal/netdial"
	"github.com/otfabric/go-otfp/core"
	"github.com/otfabric/go-otfp/internal/tlsx"
	"github.com/otfabric/go-otfp/protocols/canopen"
	"github.com/otfabric/go-otfp/protocols/iec104"
	"github.com/spf13/cobra"
)

type detectFlags struct {
	port      int
	ports     []string
	network   string
	useTLS    bool
	timeout   time.Duration
	overall   time.Duration
	protocols []string
	exclude   []string
	identify  bool
	safe      bool
	parallel  bool
	maxConc   int
	minGap    time.Duration
	allProbes bool
	format    string
	path      string
	// canopenNode is the CANopen node identified through a CiA 309-3
	// gateway; 0 means the gateway's default node.
	canopenNode int
	// iec104StartDT lets --identify start data transfer at an IEC 104
	// station (STARTDT, acknowledgement, STOPDT).
	iec104StartDT bool
	// yes confirms a step that changes a station's state (--iec104-startdt).
	yes   bool
	trace bool
	debug bool
	// sourceAddr and proxy build the dialer of every probe (netdial).
	sourceAddr string
	proxy      string
}

var detectFormats = []string{"text", "json", "table"}

func detectCommand(stdout, stderr io.Writer) *cobra.Command {
	var f detectFlags
	cmd := &cobra.Command{
		Use:   "detect <host>[:port] | <scheme>://<host>:<port>",
		Short: "Detect the OT protocols a target speaks",
		Long: `Detect which OT protocol a target speaks by sending each protocol's standard
handshake or one harmless request and judging the reply.

The target is a host with an optional port and scheme:

  otprobe detect 10.0.0.5:502               one TCP port
  otprobe detect udp://10.0.0.5:47808       one UDP port (BACnet, PROFINET, EtherNet/IP)
  otprobe detect tls://10.0.0.5:802         TCP over TLS (Modbus Security, wss://, https://)
  otprobe detect 10.0.0.5                   sweep the protocols' well-known ports
  otprobe detect 10.0.0.5 --ports 502,102   sweep these ports

A sweep tries, on each port, only the protocols registered for it; a
single port tries every protocol of its transport, that port's first.

Exit codes: 0 detected, 1 no match (findings), 2 usage, 3 invalid input,
4 transport (refused, unreachable, TLS), 5 timeout, 7 matched below high
confidence (partial), 10 output or internal error, 130 interrupted. See
docs/exitcodes.md.`,
		Example: `  otprobe detect 10.0.0.5:502 --identify
  otprobe detect 10.0.0.5:102 --protocol s7comm --format json
  otprobe detect udp://10.0.0.5:47808 --identify --trace
  otprobe detect 10.0.0.5 --safe --format table`,
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: targetCompletion,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDetect(cmd.Context(), f, args[0], stdout, stderr)
		},
	}
	fl := cmd.Flags()
	fl.IntVarP(&f.port, "port", "p", 0, "target port (overrides a port in the target)")
	fl.StringSliceVar(&f.ports, "ports", nil, "sweep these ports, e.g. 502,102,44818 (default: each protocol's well-known ports)")
	fl.StringVar(&f.network, "network", "", "transport: tcp or udp (default: from the scheme, else tcp)")
	fl.BoolVar(&f.useTLS, "tls", false, "probe over TLS (server certificates are not verified)")
	fl.DurationVarP(&f.timeout, "timeout", "t", core.DefaultTimeout, "per-operation timeout (dial, write, read)")
	fl.DurationVar(&f.overall, "deadline", 0, "deadline for the whole scan (0 = none)")
	fl.StringSliceVar(&f.protocols, "protocol", nil, "probe only these protocols (repeatable or comma-separated)")
	fl.StringSliceVar(&f.exclude, "exclude", nil, "skip these protocols")
	fl.BoolVarP(&f.identify, "identify", "i", false, "read the device identity (vendor, model, version, serial) where supported")
	fl.BoolVar(&f.safe, "safe", false, "OT-safe scan: passive probes only, likely protocols only, 250ms between probes and between the ports of a sweep; refuses --iec104-startdt (--min-interval, --parallel and --all given with it take precedence)")
	fl.BoolVar(&f.parallel, "parallel", false, "probe protocols concurrently (many field devices accept one connection: off by default)")
	fl.IntVar(&f.maxConc, "max-concurrency", 0, "limit concurrent probes with --parallel (0 = unbounded)")
	fl.DurationVar(&f.minGap, "min-interval", 0, "minimum delay between probes, and between the ports of a sweep")
	fl.BoolVar(&f.allProbes, "all", false, "run every applicable probe instead of stopping at the first confident match")
	formatFlag(cmd, &f.format, detectFormats...)
	fl.StringVar(&f.path, "path", "", "WebSocket path OCPP tries first, starting with / (e.g. /ocpp/<station id>)")
	fl.IntVar(&f.canopenNode, "canopen-node", 0, "CANopen node (1-127) to identify through a CiA 309-3 gateway (default: the gateway's default node)")
	fl.BoolVar(&f.iec104StartDT, "iec104-startdt", false, "with --identify: start data transfer at an IEC 104 station (STARTDT), acknowledge what it sends and stop again, to read its common address; takes data transfer and the acknowledged events from a connected control centre; needs --yes (not with --safe)")
	fl.BoolVar(&f.yes, "yes", false, "confirm a step that changes a station's state (--iec104-startdt)")
	fl.BoolVar(&f.trace, "trace", false, "include the raw probe and response bytes")
	fl.BoolVar(&f.debug, "debug", false, "log every probe to stderr")
	fl.StringVar(&f.sourceAddr, "source-addr", "", "bind every probe to this local IP address (an interface's address)")
	fl.StringVar(&f.proxy, "proxy", "", "probe through a SOCKS5 proxy: socks5://host:port, or socks5h:// to resolve host names at the proxy (TCP only)")

	_ = cmd.RegisterFlagCompletionFunc("protocol", protocolCompletion)
	_ = cmd.RegisterFlagCompletionFunc("exclude", protocolCompletion)
	_ = cmd.RegisterFlagCompletionFunc("network", fixedCompletion("tcp\tTCP (with --tls: TLS)", "udp\tUDP datagrams"))
	_ = cmd.RegisterFlagCompletionFunc("ports", portCompletion)
	for _, name := range []string{"port", "timeout", "deadline", "max-concurrency", "min-interval", "path", "canopen-node", "source-addr", "proxy"} {
		_ = cmd.RegisterFlagCompletionFunc(name, cobra.NoFileCompletions)
	}
	return cmd
}

// scan is one scanned target and its report.
type scan struct {
	target core.Target
	report core.Report
}

func runDetect(parent context.Context, f detectFlags, arg string, stdout, stderr io.Writer) error {
	if err := checkFormat(f.format, detectFormats...); err != nil {
		return err
	}
	targets, sweep, err := parseTargets(arg, f)
	if err != nil {
		return err
	}
	cfg, err := engineConfig(f, sweep, stderr)
	if err != nil {
		return err
	}

	ctx := parent
	if f.overall > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, f.overall)
		defer cancel()
	}

	engine := core.NewEngine(registry(f), cfg)
	scans, err := scanAll(ctx, engine, targets, sweep, cfg.MinInterval)
	if f.debug {
		flushDebug(engine)
	}
	if err != nil {
		return err
	}
	if parent.Err() != nil {
		return fail(kindInterrupted, codeContextCanceled, "interrupted")
	}
	if len(scans) == 0 {
		return fail(kindInvalidInput, codeNoFingerprinters, "no selected protocol has a well-known port to sweep; give a port")
	}
	if err := writeScans(stdout, scans, f); err != nil {
		return fail(kindOutput, codeOutputFailed, "write output: %v", err)
	}
	code := outcome(scans)
	if code == exitFindings && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		// --deadline cut the scan short: "nothing matched" is not a
		// completed finding.
		code = exitTimeout
	}
	if code != exitOK {
		return &exitStatus{code}
	}
	return nil
}

// scanner is the part of *core.Engine that scanAll uses.
type scanner interface {
	Scan(ctx context.Context, target core.Target) (core.Report, error)
}

// scanAll scans the targets one after the other. A sweep skips a port no
// selected protocol uses. The engine keeps gap (its MinInterval) between the
// probes of one scan; scanAll keeps it from one scan that probed to the
// next, and waits for no skipped port.
func scanAll(ctx context.Context, engine scanner, targets []core.Target, sweep bool, gap time.Duration) ([]scan, error) {
	var scans []scan
	for _, t := range targets {
		if len(scans) > 0 && gap > 0 && probes(engine, t) && !pause(ctx, gap) {
			break
		}
		rep, err := engine.Scan(ctx, t)
		if errors.Is(err, core.ErrNoFingerprinters) {
			if sweep {
				continue // no selected protocol uses this port
			}
			return nil, fail(kindInvalidInput, codeNoFingerprinters, "no selected protocol runs over %s", t.Network)
		}
		if err != nil {
			return nil, fail(kindInvalidInput, codeInvalidTarget, "%v", err)
		}
		scans = append(scans, scan{t, rep})
		select {
		case <-ctx.Done():
			// The caller reports the end of the context; the scans so far are kept.
			return scans, nil
		default:
		}
	}
	return scans, nil
}

// probes reports whether a scan of t would run a fingerprinter. A scan under
// a context that has already ended plans the target and starts nothing, so
// nothing is sent.
func probes(engine scanner, t core.Target) bool {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := engine.Scan(ctx, t)
	return !errors.Is(err, core.ErrNoFingerprinters)
}

// pause waits d, or until ctx ends, and reports whether d passed. Tests
// replace it to record the gaps of a sweep without waiting.
var pause = func(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// parseTargets resolves the argument and flags into one target, or into one
// target per port for a sweep.
func parseTargets(arg string, f detectFlags) ([]core.Target, bool, error) {
	t := core.Target{Timeout: f.timeout, Path: f.path}
	if f.timeout <= 0 {
		return nil, false, fail(kindInvalidInput, codeInvalidInput, "--timeout must be positive")
	}
	if hasScheme(arg) || hasPort(arg) {
		parsed, err := core.ParseTarget(arg)
		if err != nil {
			return nil, false, fail(kindInvalidInput, codeInvalidTarget, "%v", err)
		}
		t.Host, t.Port, t.Network, t.TLS = parsed.Host, parsed.Port, parsed.Network, parsed.TLS
	} else {
		t.Host = strings.Trim(arg, "[]")
	}
	if f.network != "" {
		n, err := core.ParseNetwork(f.network)
		if err != nil {
			return nil, false, fail(kindInvalidInput, codeInvalidInput, "%v", err)
		}
		t.Network = n
	}
	if f.useTLS && t.TLS == nil {
		t.TLS = tlsx.Fingerprint()
	}
	if t.TLS != nil && t.Network == core.UDP {
		return nil, false, fail(kindInvalidInput, codeInvalidFlags, "TLS is not available over UDP")
	}
	if f.proxy != "" && t.Network == core.UDP {
		return nil, false, fail(kindInvalidInput, codeInvalidFlags, "--proxy carries TCP only; UDP probes cannot go through it")
	}
	if f.port != 0 && len(f.ports) > 0 {
		return nil, false, fail(kindInvalidInput, codeInvalidFlags, "--port and --ports are exclusive")
	}
	if f.port != 0 {
		t.Port = f.port
	}
	if t.Port != 0 {
		if len(f.ports) > 0 {
			return nil, false, fail(kindInvalidInput, codeInvalidFlags, "the target has a port; --ports sweeps a bare host")
		}
		if err := t.Validate(); err != nil {
			return nil, false, fail(kindInvalidInput, codeInvalidTarget, "%v", err)
		}
		return []core.Target{t}, false, nil
	}

	// A sweep.
	ports, err := sweepPorts(f, t.Network)
	if err != nil {
		return nil, false, err
	}
	var out []core.Target
	for _, p := range ports {
		pt := t
		pt.Port = p
		if err := pt.Validate(); err != nil {
			return nil, false, fail(kindInvalidInput, codeInvalidTarget, "%v", err)
		}
		out = append(out, pt)
	}
	return out, true, nil
}

func sweepPorts(f detectFlags, n core.Network) ([]int, error) {
	if len(f.ports) > 0 {
		var out []int
		for _, s := range f.ports {
			p, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil || p < 1 || p > 65535 {
				return nil, fail(kindInvalidInput, codeInvalidInput, "--ports: %q is not a port", s)
			}
			out = append(out, p)
		}
		return out, nil
	}
	selected, err := selectedProtocols(f)
	if err != nil {
		return nil, err
	}
	seen := map[int]bool{}
	var out []int
	for _, fp := range otfp.DefaultRegistry().All() {
		info := fp.Info()
		if info.Network != n || (selected != nil && !selected[info.Protocol]) {
			continue
		}
		for _, p := range info.Ports {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Ints(out)
	return out, nil
}

// selectedProtocols returns the --protocol set, or nil for all.
func selectedProtocols(f detectFlags) (map[core.Protocol]bool, error) {
	if len(f.protocols) == 0 {
		return nil, nil
	}
	m := map[core.Protocol]bool{}
	for _, name := range f.protocols {
		p, err := core.ParseProtocol(name)
		if err != nil {
			return nil, fail(kindInvalidInput, codeInvalidProtocol, "%v (see otprobe list)", err)
		}
		m[p] = true
	}
	return m, nil
}

// registry is the default registry, with the CANopen fingerprinter set to
// --canopen-node when given, and the IEC 104 fingerprinter set to start
// data transfer in identify mode with --iec104-startdt.
func registry(f detectFlags) *core.Registry {
	fps := otfp.Fingerprinters()
	for i, fp := range fps {
		switch fp.Info().Protocol {
		case core.ProtocolCANopen:
			if f.canopenNode != 0 {
				fps[i] = canopen.NewWithConfig(canopen.Config{Node: f.canopenNode})
			}
		case core.ProtocolIEC104:
			if f.iec104StartDT {
				fps[i] = &iec104.Fingerprinter{StartDT: true}
			}
		}
	}
	return core.NewRegistry().MustRegister(fps...)
}

func engineConfig(f detectFlags, sweep bool, stderr io.Writer) (core.EngineConfig, error) {
	if f.canopenNode < 0 || f.canopenNode > 127 {
		return core.EngineConfig{}, fail(kindInvalidInput, codeInvalidFlags, "--canopen-node %d: a CANopen node is 1 to 127", f.canopenNode)
	}
	if f.iec104StartDT && f.safe {
		return core.EngineConfig{}, fail(kindInvalidInput, codeInvalidFlags, "--iec104-startdt starts data transfer at the station and acknowledges its events: it is not sent with --safe")
	}
	if f.iec104StartDT && !f.identify {
		return core.EngineConfig{}, fail(kindInvalidInput, codeInvalidFlags, "--iec104-startdt needs --identify")
	}
	if f.iec104StartDT && !f.yes {
		return core.EngineConfig{}, fail(kindUsage, codeConfirmationRequired, "--iec104-startdt starts data transfer at the station and acknowledges its events: confirm with --yes")
	}
	cfg := core.DefaultEngineConfig()
	if f.safe {
		cfg = core.SafeEngineConfig()
	}
	// A sweep probes, on each port, that port's protocols only.
	cfg.LikelyOnly = cfg.LikelyOnly || sweep
	if f.identify {
		cfg.Mode = core.ModeIdentify
	}
	cfg.Trace = f.trace
	cfg.Parallel = f.parallel
	if f.maxConc < 0 {
		return cfg, fail(kindInvalidInput, codeInvalidInput, "--max-concurrency must not be negative")
	}
	if f.maxConc > 0 && !f.parallel {
		return cfg, fail(kindInvalidInput, codeInvalidFlags, "--max-concurrency needs --parallel")
	}
	cfg.MaxConcurrency = f.maxConc
	if f.minGap > 0 {
		cfg.MinInterval = f.minGap
	}
	if f.allProbes {
		cfg.EarlyStop = false
	}
	sel, err := selectedProtocols(f)
	if err != nil {
		return cfg, err
	}
	for p := range sel {
		cfg.Protocols = append(cfg.Protocols, p)
	}
	for _, name := range f.exclude {
		p, err := core.ParseProtocol(name)
		if err != nil {
			return cfg, fail(kindInvalidInput, codeInvalidProtocol, "%v (see otprobe list)", err)
		}
		cfg.Exclude = append(cfg.Exclude, p)
	}
	dial, err := netdial.New(f.sourceAddr, f.proxy)
	if err != nil {
		return cfg, fail(kindInvalidInput, codeInvalidInput, "%v", err)
	}
	cfg.Dialer = dial
	if f.debug {
		// The engine may call the Logger and OnProbe at the same time.
		w := &lockedWriter{w: stderr}
		cfg.Logger = core.NewSlogLogger(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug}))
		// Progress lines are observations (OnProbe), not the audit gate
		// (Observer.OnStart): no probe waits for them, and one that fails
		// changes no result.
		cfg.OnProbe = debugFacts{w}.fact
	}
	return cfg, nil
}

// outcome maps the scans to the exit code: detected, partial, no match
// (findings), or, when nothing answered at all, transport, timeout or
// internal (a fingerprinter failed).
func outcome(scans []scan) int {
	var detected, partial, answered, transport, timedOut, internal bool
	for _, s := range scans {
		for _, r := range s.report.Results {
			switch {
			case r.Matched && r.Confidence >= core.ConfidenceHigh:
				detected = true
			case r.Matched:
				partial = true
			case r.Error == nil:
				answered = true
			default:
				switch resultKind(r.Error) {
				case kindTransport:
					transport = true
				case kindTimeout:
					timedOut = true
				case kindInternal:
					internal = true
				}
			}
		}
	}
	switch {
	case detected:
		return exitOK
	case partial:
		return exitPartial
	case answered:
		return exitFindings
	case transport:
		return exitTransport
	case timedOut:
		return exitTimeout
	case internal:
		return exitInternal
	}
	return exitFindings
}

// resultKind classifies the error of one probe result by the library's
// typed errors: a dial or I/O failure (refused, unreachable, reset, TLS
// handshake) is transport, a deadline is timeout, and a fingerprinter or
// an Observer.OnStart that failed by itself (the engine reports a panic as
// a DetectError of op "detect" or "observer") is internal. otprobe sets no
// Observer since it moved to go-otfp v0.15.0: its --debug lines are
// OnProbe facts. A failing observation or Logger is no probe's result: it
// is counted, and the result stands. A probe that the scan's context or the
// engine's per-probe bound (EngineConfig.ProbeTimeout) ended, one the
// engine stopped waiting for (core.ErrAbandoned) or did not start (a
// DetectError of the context's error), is a timeout when a deadline ended
// it; an interrupt is reported by detect itself. Anything else is left to
// the other results.
func resultKind(err error) kind {
	if errors.Is(err, core.ErrAbandoned) || isContextEnd(err) {
		if core.IsTimeout(err) {
			return kindTimeout
		}
		return ""
	}
	if te, ok := errors.AsType[*core.TimeoutError](err); ok && te != nil {
		return kindTimeout
	}
	if ce, ok := errors.AsType[*core.ConnectionError](err); ok && ce != nil {
		return kindTransport
	}
	if de, ok := errors.AsType[*core.DetectError](err); ok && de != nil {
		switch de.Op {
		case "detect", "observer":
			return kindInternal
		}
		return kindTransport
	}
	if core.IsTimeout(err) {
		return kindTimeout
	}
	return ""
}

// isContextEnd reports whether err is a DetectError whose own error is the
// end of the scan's context: the engine did not start the probe.
func isContextEnd(err error) bool {
	de, ok := errors.AsType[*core.DetectError](err)
	return ok && de != nil && (de.Err == context.Canceled || de.Err == context.DeadlineExceeded) //nolint:errorlint // the context's own error, not one wrapping it
}

func hasScheme(s string) bool { return strings.Contains(s, "://") }

// hasPort reports whether s ends in a port: "host:502", "[::1]:502". A bare
// IPv6 address ("::1", "[::1]") has none.
func hasPort(s string) bool {
	if strings.HasPrefix(s, "[") {
		i := strings.LastIndex(s, "]")
		return i >= 0 && i+1 < len(s) && s[i+1] == ':'
	}
	return strings.Count(s, ":") == 1
}

// debugFacts writes the --debug progress lines: one when a probe starts and
// one when it ends. The engine delivers them in order, on a lane of their
// own, and no probe waits for them.
type debugFacts struct{ w io.Writer }

// lockedWriter writes one line at a time to w, for the --debug lines of the
// Logger and of OnProbe, which the engine may call at the same time.
type lockedWriter struct {
	mu sync.Mutex // guards w
	w  io.Writer
}

func (l *lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

func (d debugFacts) fact(f core.ProbeFact) {
	switch f.Stage {
	case core.ProbeStarted:
		fmt.Fprintf(d.w, "probe %s %s\n", f.Protocol.Slug(), printable(f.Target.String()))
	case core.ProbeFinished:
		state := "no match"
		switch {
		case f.Matched:
			state = fmt.Sprintf("matched %.2f", f.Confidence)
		case f.Err != nil:
			state = "error: " + f.Err.Error()
		}
		fmt.Fprintf(d.w, "  -> %s %s (%s, %d octets sent, %d received)\n", f.Protocol.Slug(), printable(state),
			f.Duration.Round(time.Millisecond), f.Counts.Written, f.Counts.Read)
	}
}

// debugFlushBound is how long otprobe waits for the --debug lines still
// queued when the scans end.
const debugFlushBound = 2 * time.Second

// flushDebug lets the --debug lines the engine queued reach stderr before
// the results are written, within debugFlushBound.
func flushDebug(engine *core.Engine) {
	ctx, cancel := context.WithTimeout(context.Background(), debugFlushBound)
	defer cancel()
	_ = engine.Flush(ctx) // a line not written in time is not worth more waiting
}
