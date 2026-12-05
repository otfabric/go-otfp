// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-otfp/core"
)

// panicValue is a panic value whose Error method panics.
type panicValue struct{}

func (panicValue) Error() string { panic("otprobe test: Error of the panic value panics") }

// asPanicsErr is a probe's error whose As method panics with panicValue.
type asPanicsErr struct{}

func (asPanicsErr) Error() string { return "otprobe test: application error" }
func (asPanicsErr) As(any) bool   { panic(panicValue{}) }
func (asPanicsErr) Unwrap() error { return nil }

// errFP returns no match and asPanicsErr.
type errFP struct{}

func (errFP) Info() core.Info {
	return core.Info{Protocol: core.ProtocolModbus, Network: core.TCP, Ports: []int{502}}
}

func (errFP) Detect(context.Context, core.Target, core.Options) (core.Result, error) {
	return core.NoMatch(core.ProtocolModbus), asPanicsErr{}
}

// TestDebugSurvivesAPanicValueWhoseErrorPanics: with the --debug
// configuration (a Logger), a method of a probe's error that panics with a
// value whose own Error panics ends neither the process nor the scan
// (go-otfp v0.17.0). It runs in a child process. It fails on v0.16.1, where
// that value was rendered on the probe's goroutine and ended the process.
func TestDebugSurvivesAPanicValueWhoseErrorPanics(t *testing.T) {
	if os.Getenv("OTPROBE_PANIC_VALUE_CHILD") != "" {
		cfg, err := engineConfig(detectFlags{debug: true, timeout: core.DefaultTimeout}, false, io.Discard)
		if err != nil {
			fmt.Printf("engineConfig: %v\n", err)
			return
		}
		e := core.NewEngine(core.NewRegistry().MustRegister(errFP{}), cfg)
		_, _ = e.Scan(context.Background(), core.Target{Host: "127.0.0.1", Port: 502, Timeout: time.Second})
		_ = e.Flush(context.Background())
		fmt.Printf("child survived: RecoveredPanics=%d\n", e.Stats().RecoveredPanics)
		return
	}
	cmd := osexec.Command(os.Args[0], "-test.run=^TestDebugSurvivesAPanicValueWhoseErrorPanics$", "-test.count=1")
	cmd.Env = append(os.Environ(), "OTPROBE_PANIC_VALUE_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "child survived: RecoveredPanics=1") {
		first := string(out)
		if i := strings.Index(first, "\ngoroutine "); i > 0 {
			first = first[:i]
		}
		if len(first) > 400 {
			first = first[:400]
		}
		t.Errorf("with --debug, a panic value whose Error panics ended the process (%v):\n%s", err, first)
	}
}
