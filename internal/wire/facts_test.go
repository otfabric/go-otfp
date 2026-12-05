// SPDX-License-Identifier: MIT

package wire

import (
	"context"
	"net"
	"testing"

	"github.com/otfabric/go-otfp/core"
)

// funcFP runs detect over a session dialled through the engine's options.
type funcFP struct {
	network core.Network
	detect  func(s *Session)
}

func (f funcFP) Info() core.Info {
	return core.Info{Protocol: core.ProtocolBACnet, Network: f.network}
}

func (f funcFP) Detect(ctx context.Context, t core.Target, o core.Options) (core.Result, error) {
	s, err := Dial(ctx, core.ProtocolBACnet, t, o)
	if err != nil {
		return core.NoMatch(core.ProtocolBACnet), err
	}
	defer s.Close() //nolint:errcheck
	s.Retries = 0
	f.detect(s)
	return core.NoMatch(core.ProtocolBACnet), nil
}

// counts runs fp through an engine whose Dialer returns c, and returns the
// counts of its ProbeFinished fact.
func counts(t *testing.T, network core.Network, c net.Conn, detect func(s *Session)) core.ProbeCounts {
	t.Helper()
	var got []core.ProbeFact
	e := core.NewEngine(core.NewRegistry().MustRegister(funcFP{network, detect}), core.EngineConfig{
		Dialer:  func(context.Context, string, string) (net.Conn, error) { return c, nil },
		OnProbe: func(f core.ProbeFact) { got = append(got, f) },
	})
	if _, err := e.Detect(context.Background(), core.Target{Host: "192.0.2.1", Port: 47808, Network: network}, core.ProtocolBACnet); err != nil {
		t.Fatal(err)
	}
	if err := e.Flush(context.Background()); err != nil { // the facts are delivered on the engine's lane
		t.Fatal(err)
	}
	if len(got) == 0 || got[len(got)-1].Stage != core.ProbeFinished {
		t.Fatalf("facts %+v", got)
	}
	return got[len(got)-1].Counts
}

// The anomalies a session notes reach the probe's facts: datagrams
// discarded, the stray bound, a datagram that filled its buffer, and a
// read that stopped at its bound inside a frame.
func TestSessionNotesAnomalies(t *testing.T) {
	c := &fakeConn{reads: append(strays(2, "stale"), readResult{data: []byte("answer!!")})}
	got := counts(t, core.UDP, c, func(s *Session) {
		_, _ = s.RoundTripUDP("probe", []byte("probe"), 8, func(dg []byte) bool { return string(dg) != "stale" })
	})
	if got.Discarded != 2 || got.ReadLimit != 1 || got.StrayLimit != 0 || got.Connections != 1 || got.Written != 5 {
		t.Errorf("UDP: %+v", got)
	}

	c = &fakeConn{reads: strays(MaxStrays, "stale")}
	got = counts(t, core.UDP, c, func(s *Session) {
		_, _ = s.RoundTripDatagram("probe", []byte("probe"), 64, stale)
	})
	if got.Discarded != MaxStrays || got.StrayLimit != 1 {
		t.Errorf("UDP strays: %+v", got)
	}

	c = &fakeConn{reads: []readResult{{data: []byte{0, 100}}, {data: []byte{1, 2}}}}
	got = counts(t, core.TCP, c, func(s *Session) {
		_, _ = s.RoundTrip("probe", []byte("p"), func(b []byte) int { return 100 }, 4)
	})
	if got.ReadLimit != 1 || got.Read != 4 {
		t.Errorf("TCP: %+v", got)
	}
}
