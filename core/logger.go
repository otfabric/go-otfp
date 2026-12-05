// SPDX-License-Identifier: MIT

package core

import (
	"context"
	"fmt"
	"log/slog"
)

// Logger receives debug and diagnostic output. Logging is silent by
// default. Methods are called synchronously on the goroutine of the probe
// that logs, with no lock of the engine held, and should not block; with
// EngineConfig.Parallel they are called from several goroutines at once.
//
// A Logger only observes, since v0.14.0: a method that panics is recovered
// where the engine calls it and where a fingerprinter calls the Logger of
// its Options, and counted (EngineStats.FailedObservations); the probe's
// result, the scan's early stop and what is sent are as without it. So is a
// method that calls runtime.Goexit where the engine calls it, about a
// settled result. A method still running when the probe's context ends or
// its bound passes is abandoned like an Observer callback (see Observer).
// Inside a fingerprinter, the Logger is a step of the probe: one that
// blocks there holds the probe until its bound, and one that calls
// runtime.Goexit there ends the probe (LIMITATIONS.md).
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
// (Options.Logger): a method that panics is recovered and counted, so that
// a failing Logger changes no outcome. One that calls runtime.Goexit is
// counted and ends the probe's goroutine (see Logger).
type observedLogger struct {
	l Logger
	b *budget
}

func (o observedLogger) call(f func()) {
	returned := false
	defer func() {
		if !returned {
			_ = recover()
			o.b.failed.Add(1)
		}
	}()
	f()
	returned = true
}

func (o observedLogger) Debugf(f string, a ...any) { o.call(func() { o.l.Debugf(f, a...) }) }
func (o observedLogger) Infof(f string, a ...any)  { o.call(func() { o.l.Infof(f, a...) }) }
func (o observedLogger) Warnf(f string, a ...any)  { o.call(func() { o.l.Warnf(f, a...) }) }
func (o observedLogger) Errorf(f string, a ...any) { o.call(func() { o.l.Errorf(f, a...) }) }
