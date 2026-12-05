// SPDX-License-Identifier: MIT

package core

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

// Logger receives debug and diagnostic output. Logging is silent by
// default. Methods are called on the engine's observation lane, one at a
// time and in order, never on a probe's goroutine, with no lock of the
// engine held, and should not block.
//
// A Logger only observes: what it does changes no result, no early stop
// and no probe sent, nor the probes' budget. A fingerprinter logs through
// the Logger of its Options, which formats the line on the fingerprinter's
// goroutine and queues it; the engine queues its own lines the same way.
// A line the lane cannot hold is dropped and counted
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
func NewSlogLogger(h slog.Handler) Logger {
	if h == nil {
		return nopLogger{}
	}
	return slogLogger{h: h, l: slog.New(h)}
}

type slogLogger struct {
	h slog.Handler
	l *slog.Logger
}

func (s slogLogger) logf(level slog.Level, f string, a []any) {
	if s.h.Enabled(context.Background(), level) {
		s.l.Log(context.Background(), level, fmt.Sprintf(f, a...))
	}
}

func (s slogLogger) Debugf(f string, a ...any) { s.logf(slog.LevelDebug, f, a) }
func (s slogLogger) Infof(f string, a ...any)  { s.logf(slog.LevelInfo, f, a) }
func (s slogLogger) Warnf(f string, a ...any)  { s.logf(slog.LevelWarn, f, a) }
func (s slogLogger) Errorf(f string, a ...any) { s.logf(slog.LevelError, f, a) }

// observedLogger is the Logger the engine gives fingerprinters
// (Options.Logger): it formats each line on the caller's goroutine, so
// that the arguments, which may be buffers the caller reuses, are read
// before the call returns, and queues it on the engine's observation lane.
// It never waits for the application's Logger.
type observedLogger struct {
	l     Logger
	lane  *lane
	bound time.Duration
}

func (o observedLogger) queue(m func(Logger, string, ...any), f string, a []any) {
	line := fmt.Sprintf(f, a...)
	l := o.l
	o.lane.add(delivery{call: func() { m(l, "%s", line) }, bound: o.bound})
}

func (o observedLogger) Debugf(f string, a ...any) { o.queue(Logger.Debugf, f, a) }
func (o observedLogger) Infof(f string, a ...any)  { o.queue(Logger.Infof, f, a) }
func (o observedLogger) Warnf(f string, a ...any)  { o.queue(Logger.Warnf, f, a) }
func (o observedLogger) Errorf(f string, a ...any) { o.queue(Logger.Errorf, f, a) }
