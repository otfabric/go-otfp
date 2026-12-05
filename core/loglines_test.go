// SPDX-License-Identifier: MIT

package core_test

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	. "github.com/otfabric/go-otfp/core"
	"github.com/otfabric/go-otfp/internal/wire"
)

// llFP runs log (when set) with its Options and returns a non-match.
type llFP struct {
	log func(context.Context, Options)
}

func (llFP) Info() Info { return modbusInfo }
func (f llFP) Detect(ctx context.Context, _ Target, o Options) (Result, error) {
	if f.log != nil {
		f.log(ctx, o)
	}
	return NoMatch(ProtocolModbus), nil
}

// llCounter counts how often it is formatted.
type llCounter struct{ n *atomic.Int64 }

func (s llCounter) String() string { s.n.Add(1); return "x" }

type llDiscard struct{}

func (llDiscard) Write(p []byte) (int, error) { return len(p), nil }

// NewSlogLogger formats a message only when the handler is enabled for
// its level, also where a fingerprinter logs under the engine
// (Options.Logger): a line at a disabled level is neither formatted nor
// queued.
func TestDisabledLevelIsNotFormatted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var n atomic.Int64
		fp := llFP{log: func(_ context.Context, o Options) { o.Log().Debugf("line %v", llCounter{&n}) }}
		h := slog.NewTextHandler(llDiscard{}, &slog.HandlerOptions{Level: slog.LevelInfo})
		e := NewEngine(NewRegistry().MustRegister(fp), EngineConfig{Logger: NewSlogLogger(h)})
		_, _ = e.Detect(context.Background(), loopback, ProtocolModbus)
		_ = e.Flush(context.Background())
		synctest.Wait()
		if got := n.Load(); got != 0 {
			t.Errorf("a Debug line with the handler at Info was formatted %d time(s)", got)
		}
	})
}

// The level a NewSlogLogger keeps is checked again with each message it
// writes: the engine's line about each probe's result renews it, so a
// handler whose level is lowered sees a fingerprinter's lines from the next
// probe on, and one whose level is raised stops getting them.
func TestSlogLevelChangeTakesEffect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var n atomic.Int64
		fp := llFP{log: func(_ context.Context, o Options) { o.Log().Debugf("line %v", llCounter{&n}) }}
		var level slog.LevelVar
		level.Set(slog.LevelInfo)
		e := NewEngine(NewRegistry().MustRegister(fp), EngineConfig{
			Logger: NewSlogLogger(slog.NewTextHandler(llDiscard{}, &slog.HandlerOptions{Level: &level}))})
		detect := func() int64 {
			before := n.Load()
			_, _ = e.Detect(context.Background(), loopback, ProtocolModbus)
			if err := e.Flush(context.Background()); err != nil {
				t.Fatal(err)
			}
			return n.Load() - before
		}
		if got := detect(); got != 0 {
			t.Errorf("at Info: the Debug line was formatted %d time(s)", got)
		}
		level.Set(slog.LevelDebug)
		detect() // its result line renews the check
		if got := detect(); got != 1 {
			t.Errorf("lowered to Debug: the line was formatted %d time(s), want 1", got)
		}
		level.Set(slog.LevelWarn)
		detect()
		if got := detect(); got != 0 {
			t.Errorf("raised to Warn: the Debug line was formatted %d time(s)", got)
		}
	})
}

// llSlowLogger holds every Debugf call until release, then records what it
// received.
type llSlowLogger struct {
	release       chan struct{}
	octets, lines *atomic.Int64
	longest       *atomic.Int64
}

func (l llSlowLogger) Debugf(f string, a ...any) {
	<-l.release
	s := fmt.Sprintf(f, a...)
	l.octets.Add(int64(len(s)))
	l.lines.Add(1)
	for {
		m := l.longest.Load()
		if int64(len(s)) <= m || l.longest.CompareAndSwap(m, int64(len(s))) {
			break
		}
	}
}
func (llSlowLogger) Infof(string, ...any)  {}
func (llSlowLogger) Warnf(string, ...any)  {}
func (llSlowLogger) Errorf(string, ...any) {}

// The text a session logs about its exchanges, and the text an engine
// holds for a Logger that is slow, are bounded in octets: a peer's large
// responses add at most a bounded line each, and no more than the lane's
// bound of text is held, whatever the Logger.
func TestLoggedTextIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const probes, frame = 16, 1 << 20
		release := make(chan struct{})
		var octets, lines, longest atomic.Int64
		resp := make([]byte, frame)
		fp := llFP{log: func(ctx context.Context, o Options) {
			c, peer := net.Pipe()
			defer peer.Close() //nolint:errcheck
			s := wire.Wrap(ctx, ProtocolModbus, loopback, c, o)
			defer s.Close() //nolint:errcheck
			s.Record("read", []byte{1}, resp)
			o.Log().Debugf("%s", strings.Repeat("y", 2*frame)) // a fingerprinter of its own
		}}
		e := NewEngine(NewRegistry().MustRegister(fp), EngineConfig{
			Logger: llSlowLogger{release: release, octets: &octets, lines: &lines, longest: &longest}})
		target := loopback
		target.Timeout = time.Hour // nothing is abandoned while the Logger waits
		for range probes {
			_, _ = e.Detect(context.Background(), target, ProtocolModbus)
		}
		close(release)
		if err := e.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if m := longest.Load(); m > 8<<10 {
			t.Errorf("a line of %d octets reached the Logger; want each bounded", m)
		}
		if total := octets.Load(); total > 1<<20 {
			t.Errorf("the Logger received %d octets in %d lines for %d probes of a %d-octet response; want the text bounded", total, lines.Load(), probes, frame)
		}
		if lines.Load() != 3*probes {
			t.Errorf("%d lines delivered, want %d (exchange, own line, result per probe)", lines.Load(), 3*probes)
		}
	})
}
