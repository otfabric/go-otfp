// SPDX-License-Identifier: MIT

package core

import (
	"context"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Logger receives debug and diagnostic output. Logging is silent by
// default. Methods are called on the engine's observation lane, one at a
// time and in order, never on a probe's goroutine, with no lock of the
// engine held, and should not block.
//
// A Logger only observes: what it does changes no result, no early stop
// and no probe sent, nor the probes' budget. A fingerprinter logs through
// the Logger of its Options, which formats the line on the fingerprinter's
// goroutine, cut to 4096 octets, and queues it; the engine queues its own
// lines the same way. A line the lane cannot hold (ObservationQueue
// observations, or 1 MiB of queued log text) is dropped and counted
// (EngineStats.DroppedObservations). A method that panics or calls
// runtime.Goexit is counted (EngineStats.FailedObservations); one that
// has not returned after the target's per-operation timeout is abandoned
// and counted (EngineStats.AbandonedObservations), and the lane goes on
// without it. Since v0.15.0; see Engine.Flush to wait for queued lines.
type Logger interface {
	Debugf(format string, args ...any)
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
	Errorf(format string, args ...any)
}

// NopLogger returns a Logger that discards everything.
func NopLogger() Logger { return nopLogger{} }

type nopLogger struct{}

func (nopLogger) Debugf(string, ...any) {}
func (nopLogger) Infof(string, ...any)  {}
func (nopLogger) Warnf(string, ...any)  {}
func (nopLogger) Errorf(string, ...any) {}

// NewSlogLogger adapts a slog.Handler. Messages are only formatted when the
// handler is enabled for their level. A nil handler returns NopLogger.
//
// The Logger keeps which of its four levels the handler is enabled for: it
// asks the handler (Handler.Enabled) when it is made, on the caller's
// goroutine, and again with each message it writes. Under the engine a
// fingerprinter's line at a level the handler was not enabled for at the
// last check is neither formatted nor queued, so no application code runs
// on the probe's goroutine for it; the engine's line about each probe's
// result goes through the Logger and renews the check, so a change of the
// handler's level takes effect from the next probe on. Since v0.16.0
// (v0.15.0 formatted every line a fingerprinter logged).
func NewSlogLogger(h slog.Handler) Logger {
	if h == nil {
		return nopLogger{}
	}
	s := slogLogger{h: h, l: slog.New(h), on: new(atomic.Uint32)}
	s.check()
	return s
}

type slogLogger struct {
	h  slog.Handler
	l  *slog.Logger
	on *atomic.Uint32 // bit i: enabled for slogLevels[i] at the last check
}

// slogLevels are the levels of the Logger's four methods.
var slogLevels = [...]slog.Level{slog.LevelDebug, slog.LevelInfo, slog.LevelWarn, slog.LevelError}

// check asks the handler which levels it is enabled for and keeps the
// answer.
func (s slogLogger) check() {
	var on uint32
	for i, l := range slogLevels {
		if s.h.Enabled(context.Background(), l) {
			on |= 1 << i
		}
	}
	s.on.Store(on)
}

// Indexes of slogLevels, one per method of Logger.
const (
	levelDebug = iota
	levelInfo
	levelWarn
	levelError
)

// enabled reports whether the handler was enabled for slogLevels[i] at the
// last check. It runs no application code.
func (s slogLogger) enabled(i int) bool { return s.on.Load()&(1<<i) != 0 }

func (s slogLogger) logf(i int, f string, a []any) {
	s.check()
	if s.enabled(i) {
		s.l.Log(context.Background(), slogLevels[i], fmt.Sprintf(f, a...))
	}
}

func (s slogLogger) Debugf(f string, a ...any) { s.logf(levelDebug, f, a) }
func (s slogLogger) Infof(f string, a ...any)  { s.logf(levelInfo, f, a) }
func (s slogLogger) Warnf(f string, a ...any)  { s.logf(levelWarn, f, a) }
func (s slogLogger) Errorf(f string, a ...any) { s.logf(levelError, f, a) }

// observedLogger is the Logger the engine gives fingerprinters
// (Options.Logger): it formats each line on the caller's goroutine, so
// that the arguments, which may be buffers the caller reuses, are read
// before the call returns, and queues it on the engine's observation lane.
// It never waits for the application's Logger. A line at a level that a
// Logger of NewSlogLogger does not write (see there) is dropped before it
// is formatted.
type observedLogger struct {
	l     Logger
	lane  *lane
	bound time.Duration
}

// maxLogLine bounds the octets of one line a fingerprinter logs under the
// engine; the rest is cut and counted.
const maxLogLine = 4096

func (o observedLogger) queue(m func(Logger, string, ...any), level int, f string, a []any) {
	if s, ok := o.l.(slogLogger); ok && !s.enabled(level) {
		return
	}
	line := clip(fmt.Sprintf(f, a...))
	l := o.l
	o.lane.add(delivery{call: func() { m(l, "%s", line) }, bound: o.bound, size: len(line)})
}

// clip cuts line to at most maxLogLine octets, at a character boundary,
// and says how long it was.
func clip(line string) string {
	if len(line) <= maxLogLine {
		return line
	}
	cut := maxLogLine
	for cut > 0 && !utf8.RuneStart(line[cut]) {
		cut--
	}
	return fmt.Sprintf("%s ... (%d octets)", line[:cut], len(line))
}

func (o observedLogger) Debugf(f string, a ...any) { o.queue(Logger.Debugf, levelDebug, f, a) }
func (o observedLogger) Infof(f string, a ...any)  { o.queue(Logger.Infof, levelInfo, f, a) }
func (o observedLogger) Warnf(f string, a ...any)  { o.queue(Logger.Warnf, levelWarn, f, a) }
func (o observedLogger) Errorf(f string, a ...any) { o.queue(Logger.Errorf, levelError, f, a) }
