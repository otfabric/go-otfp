// SPDX-License-Identifier: MIT

// Command observe shows the three observability hooks of a scan: OnProbe
// facts for progress, a slog Logger for diagnostics, and Trace for the raw
// bytes of every exchange.
//
//	go run ./examples/observe
package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"log"
	"log/slog"
	"os"
	"time"

	otfp "github.com/otfabric/go-otfp"
	"github.com/otfabric/go-otfp/core"
	"github.com/otfabric/go-otfp/examples/internal/demo"
)

// progress prints each probe as it starts and ends. It only observes: the
// engine delivers facts on a goroutine of its own, in order, and no probe
// waits for them. It must not block for long: a fact that has not been
// handled after the target's timeout is abandoned, and facts the engine
// cannot hold are dropped and counted (Engine.Stats). Observer.OnStart is
// the audit gate, not a progress hook: a probe waits for it.
func progress(f core.ProbeFact) {
	switch f.Stage {
	case core.ProbeStarted:
		fmt.Printf("-> %-10s %s\n", f.Protocol.Slug(), f.Target)
	case core.ProbeFinished:
		state := "no match"
		switch {
		case f.Matched:
			state = fmt.Sprintf("matched %.2f", f.Confidence)
		case f.Err != nil:
			state = "error: " + f.Err.Error()
		}
		fmt.Printf("<- %-10s %s\n", f.Protocol.Slug(), state)
	}
}

func main() {
	addr, stop := demo.Modbus()
	defer stop()
	target, _ := core.ParseTarget(addr)
	target.Timeout = time.Second

	cfg := core.DefaultEngineConfig()
	cfg.OnProbe = progress
	cfg.Trace = true
	// Debug logging to stderr; at info level the library stays silent.
	cfg.Logger = core.NewSlogLogger(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg.Protocols = []core.Protocol{core.ProtocolMMS, core.ProtocolModbus}

	engine := otfp.NewEngine(cfg)
	rep, err := engine.Scan(context.Background(), target)
	if err != nil {
		log.Fatal(err)
	}
	// Let the progress lines and log lines still queued reach the terminal.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = engine.Flush(ctx)
	for _, r := range rep.Results {
		for _, x := range r.Exchanges {
			fmt.Printf("   %s %s\n     > %s\n     < %s\n", r.Protocol.Slug(), x.Label, hex.EncodeToString(x.Probe), hex.EncodeToString(x.Response))
		}
	}
	fmt.Printf("best: %s (id %s, %s)\n", rep.Best, rep.Best.DetectionID, rep.Duration.Round(time.Millisecond))
}
