// SPDX-License-Identifier: MIT

package e2e_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	otfp "github.com/otfabric/go-otfp"
	"github.com/otfabric/go-otfp/core"
	"github.com/otfabric/go-otfp/internal/testsrv"
	"github.com/otfabric/go-otfp/protocols/iec104"
)

// wireCounter counts what reaches one loopback port, over TCP and UDP.
type wireCounter struct {
	tcp             net.Listener
	udp             net.PacketConn
	conns, octets   atomic.Int64
	datagrams, udpB atomic.Int64
	wg              sync.WaitGroup
}

func countWire(t *testing.T) *wireCounter {
	t.Helper()
	w := &wireCounter{}
	var err error
	if w.tcp, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	port := w.tcp.Addr().(*net.TCPAddr).Port
	if w.udp, err = net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
		// The UDP port of the same number is taken: use another one.
		if w.udp, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
	}
	w.wg.Add(2)
	go func() {
		defer w.wg.Done()
		for {
			c, err := w.tcp.Accept()
			if err != nil {
				return
			}
			w.conns.Add(1)
			w.wg.Add(1)
			go func() {
				defer w.wg.Done()
				defer c.Close() //nolint:errcheck
				b := make([]byte, 4096)
				for {
					n, err := c.Read(b)
					w.octets.Add(int64(n))
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	go func() {
		defer w.wg.Done()
		b := make([]byte, 65536)
		for {
			n, _, err := w.udp.ReadFrom(b)
			if err != nil {
				return
			}
			w.datagrams.Add(1)
			w.udpB.Add(int64(n))
		}
	}()
	t.Cleanup(func() { _ = w.tcp.Close(); _ = w.udp.Close(); w.wg.Wait() })
	return w
}

func (w *wireCounter) targets() []core.Target {
	tcp := core.Target{Host: "127.0.0.1", Port: w.tcp.Addr().(*net.TCPAddr).Port, Timeout: 300 * time.Millisecond}
	udp := core.Target{Host: "127.0.0.1", Port: w.udp.LocalAddr().(*net.UDPAddr).Port, Network: core.UDP, Timeout: 300 * time.Millisecond}
	return []core.Target{tcp, udp}
}

func (w *wireCounter) nothing(t *testing.T) {
	t.Helper()
	time.Sleep(50 * time.Millisecond)
	if c, o, d, b := w.conns.Load(), w.octets.Load(), w.datagrams.Load(), w.udpB.Load(); c+o+d+b != 0 {
		t.Errorf("on the wire: %d connections, %d octets, %d datagrams, %d octets; want nothing", c, o, d, b)
	}
}

// fullRegistry holds every built-in fingerprinter, IEC 104 with StartDT.
func fullRegistry() *core.Registry {
	reg := core.NewRegistry()
	for _, fp := range otfp.Fingerprinters() {
		if f, ok := fp.(*iec104.Fingerprinter); ok {
			f.StartDT = true
		}
		reg.MustRegister(fp)
	}
	return reg
}

// A decision that refuses everything, however it refuses, lets no probe of
// any built-in fingerprinter reach the wire, over TCP and UDP, in identify
// mode with read-only probes, sequential and parallel, through Scan and
// Detect; every probe's result records the refusal.
func TestRefuseAllSweep(t *testing.T) {
	deciders := map[string]core.Authorizer{
		"error":  func(context.Context, core.Probe) error { return errors.New("maintenance window") },
		"panic":  func(context.Context, core.Probe) error { panic("policy bug") },
		"goexit": func(context.Context, core.Probe) error { runtime.Goexit(); return nil },
	}
	reg := fullRegistry()
	for name, decide := range deciders {
		for _, parallel := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/parallel=%v", name, parallel), func(t *testing.T) {
				w := countWire(t)
				var refused atomic.Int64
				cfg := core.EngineConfig{
					Mode: core.ModeIdentify, MaxIntrusiveness: core.ReadOnly, Parallel: parallel, Authorize: decide,
					OnProbe: func(f core.ProbeFact) {
						switch f.Stage {
						case core.ProbeRefused:
							refused.Add(1)
						case core.ProbeStarted:
							t.Errorf("started: %+v", f)
						}
					},
				}
				e := core.NewEngine(reg, cfg)
				planned := 0
				for _, tg := range w.targets() {
					plan, err := e.Plan(tg)
					if err != nil {
						t.Fatal(err)
					}
					planned += len(plan)
					rep, err := e.Scan(context.Background(), tg)
					if err != nil || len(rep.Results) != len(plan) {
						t.Fatalf("%s: %v, %d results for %d planned", tg, err, len(rep.Results), len(plan))
					}
					for _, r := range rep.Results {
						var re *core.RefusedError
						if r.Matched || !errors.As(r.Error, &re) || re.By != core.RefusedByAuthorize {
							t.Errorf("%s %s: %v (%v)", tg, r.Protocol, r, r.Error)
						}
					}
					for _, p := range plan {
						r, err := e.Detect(context.Background(), tg, p.Protocol)
						if err != nil || !errors.Is(r.Error, core.ErrRefused) {
							t.Errorf("Detect %s %s: %v %v", tg, p.Protocol, r.Error, err)
						}
					}
				}
				if err := e.Flush(context.Background()); err != nil { // facts are delivered on the engine's lane
					t.Fatal(err)
				}
				if planned != len(otfp.Fingerprinters()) {
					t.Errorf("%d probes planned over TCP and UDP; want every one of %d", planned, len(otfp.Fingerprinters()))
				}
				if int(refused.Load()) != 2*planned {
					t.Errorf("%d refusals reported; want %d", refused.Load(), 2*planned)
				}
				w.nothing(t)
			})
		}
	}
}

// A Dialer that refuses every destination with ErrRefused: the same sweep
// sends nothing, and the results are refusals, not connection errors.
func TestRefusingDialerSweep(t *testing.T) {
	w := countWire(t)
	e := core.NewEngine(fullRegistry(), core.EngineConfig{
		Mode: core.ModeIdentify, MaxIntrusiveness: core.ReadOnly, StopOnRefused: true,
		Dialer: func(_ context.Context, network, addr string) (net.Conn, error) {
			return nil, fmt.Errorf("%w: %s %s is outside the site's scope", core.ErrRefused, network, addr)
		},
	})
	for _, tg := range w.targets() {
		rep, err := e.Scan(context.Background(), tg)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rep.Results {
			var re *core.RefusedError
			if !errors.As(r.Error, &re) || re.By != core.RefusedByDialer {
				t.Errorf("%s %s: %v", tg, r.Protocol, r.Error)
			}
		}
	}
	w.nothing(t)
}

// Against the in-repo devices, an Authorize that allows one protocol per
// device: that protocol is identified, the others are refused without a
// connection, and the facts of the scan join up by scan and attempt.
func TestAuthorizeAgainstDevices(t *testing.T) {
	for speaker, handler := range speakers() {
		t.Run(speaker.Slug(), func(t *testing.T) {
			var conns atomic.Int64
			target := testsrv.TCP(t, handler)
			target.Timeout = 300 * time.Millisecond
			var mu sync.Mutex
			var fs []core.ProbeFact
			cfg := core.DefaultEngineConfig()
			cfg.EarlyStop = false
			cfg.Dialer = func(ctx context.Context, n, a string) (net.Conn, error) {
				conns.Add(1)
				var d net.Dialer
				return d.DialContext(ctx, n, a)
			}
			cfg.Authorize = func(_ context.Context, p core.Probe) error {
				if p.Protocol != speaker && p.Protocol != core.ProtocolSunSpec {
					return fmt.Errorf("%w: only %s on this device", core.ErrRefused, speaker)
				}
				return nil
			}
			cfg.OnProbe = func(f core.ProbeFact) { mu.Lock(); fs = append(fs, f); mu.Unlock() }
			e := otfp.NewEngine(cfg)
			rep, err := e.Scan(context.Background(), target)
			if err != nil {
				t.Fatal(err)
			}
			if err := e.Flush(context.Background()); err != nil { // facts are delivered on the engine's lane
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			refined := speaker == core.ProtocolModbus && rep.Best.Protocol == core.ProtocolSunSpec
			if !rep.Best.Matched || (rep.Best.Protocol != speaker && !refined) {
				t.Errorf("best %v", rep.Best)
			}
			allowed := 0
			for _, r := range rep.Results {
				if r.Protocol == speaker || r.Protocol == core.ProtocolSunSpec {
					allowed++
					continue
				}
				if !errors.Is(r.Error, core.ErrRefused) {
					t.Errorf("%s: %v", r.Protocol, r.Error)
				}
			}
			byID := map[string][]core.ProbeStage{}
			scan := ""
			for _, f := range fs {
				if scan == "" {
					scan = f.Scan
				}
				if f.Scan != scan {
					t.Errorf("two scans in one: %s %s", scan, f.Scan)
				}
				if f.DetectionID != "" {
					byID[f.DetectionID] = append(byID[f.DetectionID], f.Stage)
				}
			}
			for _, r := range rep.Results {
				var stages []string
				for _, st := range byID[r.DetectionID] {
					stages = append(stages, st.String())
				}
				got := "[" + strings.Join(stages, " ") + "]"
				want := "[refused]"
				if r.Protocol == speaker || r.Protocol == core.ProtocolSunSpec {
					want = "[started finished]"
				}
				if got != want {
					t.Errorf("%s: facts %s, want %s", r.Protocol, got, want)
				}
			}
			counted := 0
			for _, f := range fs {
				if f.Stage == core.ProbeFinished {
					counted += f.Counts.Connections
				}
			}
			if allowed == 0 || counted == 0 || int(conns.Load()) != counted {
				t.Errorf("%d connections dialled, %d counted by the facts of %d allowed probes", conns.Load(), counted, allowed)
			}
		})
	}
}
