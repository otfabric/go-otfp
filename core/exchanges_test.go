// SPDX-License-Identifier: MIT

package core_test

import (
	"context"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	. "github.com/otfabric/go-otfp/core"
	"github.com/otfabric/go-otfp/internal/wire"
)

// exFP records one exchange with a response of frame octets through a
// session, as a built-in fingerprinter does, and returns a non-match that
// carries the session's exchanges (with Options.Trace).
type exFP struct{ frame int }

func (exFP) Info() Info { return modbusInfo }
func (f exFP) Detect(ctx context.Context, target Target, o Options) (Result, error) {
	c, peer := net.Pipe()
	defer peer.Close() //nolint:errcheck
	s := wire.Wrap(ctx, ProtocolModbus, target, c, o)
	defer s.Close() //nolint:errcheck
	s.Record("read", []byte{1}, make([]byte, f.frame))
	return NoMatch(ProtocolModbus).WithExchanges(s.Exchanges()), nil
}

// exObserver holds each OnResult call until release, then adds up the
// octets of the exchanges of the results it got.
type exObserver struct {
	release           chan struct{}
	results, exOctets *atomic.Int64
}

func (exObserver) OnStart(Protocol, Target) {}
func (o exObserver) OnResult(r Result) {
	<-o.release
	o.results.Add(1)
	for _, x := range r.Exchanges {
		o.exOctets.Add(int64(len(x.Probe) + len(x.Response)))
	}
}

// heapInUse is the heap in use after a collection.
func heapInUse() int64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	return int64(m.HeapInuse)
}

// The results an engine holds for its observers, with their exchanges
// (EngineConfig.Trace), are bounded in octets while the observers fall
// behind: the lane holds at most 32 MiB of exchanges in the results queued
// for Observer.OnResult and the one being delivered, and each delivery it
// abandoned holds one more result, at most MaxAbandoned of them. A result
// past that bound is dropped and counted (DroppedObservations). The
// Logger's line about a result holds none of its exchanges. Each case
// runs ObservationQueue + MaxAbandoned probes whose result carries a 1 MiB
// response: MaxAbandoned - 1 deliveries are abandoned first, then the rest
// queue while the next one is held.
func TestQueuedResultsHoldBoundedExchanges(t *testing.T) {
	const (
		frame     = 1 << 20
		abandoned = DefaultMaxAbandoned - 1
		probes    = ObservationQueue + DefaultMaxAbandoned
		exBound   = 32 << 20
	)
	// What the lane may hold: its bound of exchanges, and one result of at
	// most a session's trace in each abandoned delivery.
	const limit = exBound + DefaultMaxAbandoned*wire.MaxTraceBytes
	run := func(t *testing.T, cfg EngineConfig) (grown int64, st EngineStats) {
		e := NewEngine(NewRegistry().MustRegister(exFP{frame: frame}), cfg)
		target := loopback
		target.Timeout = 100 * time.Millisecond // deliveries are abandoned after 100 ms
		before := heapInUse()
		for i := range probes {
			if _, err := e.Detect(context.Background(), target, ProtocolModbus); err != nil {
				t.Fatal(err)
			}
			if i < abandoned {
				time.Sleep(200 * time.Millisecond) // past the delivery's bound
			}
		}
		synctest.Wait()
		return heapInUse() - before, e.Stats()
	}
	t.Run("Observer.OnResult", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			var results, exOctets atomic.Int64
			grown, st := run(t, EngineConfig{Trace: true,
				Observer: exObserver{release: release, results: &results, exOctets: &exOctets}})
			close(release)
			synctest.Wait()
			t.Logf("%d probes of a %d-octet response: heap grew by %d MiB while OnResult was held; OnResult then got %d results with %d MiB of exchanges; stats %+v",
				probes, frame, grown>>20, results.Load(), exOctets.Load()>>20, st)
			if st.AbandonedObservationsTotal != abandoned {
				t.Errorf("%d deliveries abandoned, want %d", st.AbandonedObservationsTotal, abandoned)
			}
			if n := exOctets.Load(); n > limit {
				t.Errorf("the lane held %d MiB of exchanges for OnResult, want at most %d MiB", n>>20, limit>>20)
			}
			if grown > limit {
				t.Errorf("the heap grew by %d MiB while OnResult was held, want at most %d MiB", grown>>20, limit>>20)
			}
			if d := int64(st.DroppedObservations); d == 0 || results.Load()+d != probes {
				t.Errorf("%d of %d results delivered and %d dropped, want those past the bound dropped and counted", results.Load(), probes, d)
			}
		})
	})
	t.Run("Logger line", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			var lines atomic.Int64
			grown, st := run(t, EngineConfig{Trace: true,
				Logger: matchLogger{match: "otfp: tcp://", act: func() { <-release; lines.Add(1) }}})
			close(release)
			synctest.Wait()
			t.Logf("%d probes of a %d-octet response: heap grew by %d MiB while the Logger was held; %d lines delivered; stats %+v",
				probes, frame, grown>>20, lines.Load(), st)
			if grown > limit {
				t.Errorf("the heap grew by %d MiB while the Logger was held, want at most %d MiB", grown>>20, limit>>20)
			}
		})
	})
}

// An Authorize that has not returned when the probe's bound passes is one
// call of the application, and counts once in AbandonedTotal: the probe's
// own goroutine, which only waits for it, counts nothing.
func TestAnAbandonedAuthorizeCountsOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const n = 8
		release := make(chan struct{})
		var calls atomic.Int64
		e := NewEngine(NewRegistry().MustRegister(exFP{}), EngineConfig{
			Authorize: func(context.Context, Probe) error { calls.Add(1); <-release; return nil }})
		target := loopback
		target.Timeout = 100 * time.Millisecond
		for range n {
			_, _ = e.Detect(context.Background(), target, ProtocolModbus)
			synctest.Wait()
		}
		held := e.Stats()
		close(release)
		synctest.Wait()
		st := e.Stats()
		if calls.Load() != n || held.Abandoned != n || held.AbandonedTotal != n {
			t.Errorf("%d Authorize calls abandoned: stats %+v, want Abandoned and AbandonedTotal %d", calls.Load(), held, n)
		}
		if st.Abandoned != 0 || st.AbandonedTotal != n {
			t.Errorf("after they returned: stats %+v, want Abandoned 0 and AbandonedTotal %d", st, n)
		}
	})
}
