# Limitations

What go-otfp does not do, or does with restrictions.

## Certification and evidence

- **Nothing here is certified**, and a match is no conformance statement.
- **Results are hints, not proof.** A result says how a peer answered, not
  what it is: any host can imitate the expected response. Do not base access
  decisions on a match ([SECURITY.md](SECURITY.md)).
- Fingerprinters were checked against reference implementations and
  container images ([INTEROPERABILITY.md](INTEROPERABILITY.md)), not recorded
  against physical devices.
- Interop images that need fixtures or a PKI (Snap7, open62541, the IEEE
  2030.5 servers) are skipped when the sibling `*-interop` repositories are
  not checked out beside go-otfp.
- The interop suite uses published adapters only: not the DNP3 Step Function
  I/O server nor the PROFINET p-net device.

## Scope of the probes

- **PROFINET**: the UDP DCE/RPC endpoint is fingerprinted. DCP Identify runs
  over raw Ethernet and is not used: it needs privileges and a local
  interface.
- **CAN**: only SLCAN (Lawicel) ASCII gateways exposed over TCP.
- **CANopen**: only CiA 309-3 ASCII gateways over TCP, not raw CAN or
  CANopen over SLCAN. Identify reads one node (the gateway's default node, or
  `canopen.Config.Node`); CANopenNode has no default node until a client sets
  one, so identify then reports the gateway only. Node identity reads are
  SDO uploads on the bus and need read-only probes. The version-record form of
  `info version` is checked against the specification only: CANopenNode
  answers ERROR:100. canopend serves one TCP client at a time; concurrent
  probes queue.
- **KNXnet/IP**: Secure is recognised only when the server advertises it in
  the description (security family 0x09 or DIB 0x06); calimero-server 3.0-M1
  in secure mode does neither and is reported as `tunnelling-v2+routing`.
  Finding Secure otherwise would take a SESSION_REQUEST, which is out of
  scope. Multicast search (224.0.23.12) is not used. A silent UDP port costs
  two timeouts: route back, then the explicit HPAI.
- **MQTT**: a broker that requires credentials is detected from its CONNACK
  refusal, but not identified further (no credentials are sent). `$SYS`
  topics are broker-specific: HiveMQ CE publishes none, so it is identified
  by its MQTT 5 CONNACK properties only. A broker that closes on both MQTT
  3.1.1 and 5 (MQTT 3.1 only, or one that drops unknown clients) is not
  detected.
- **Sparkplug B**: detection is passive observation of the broker. Edge-node
  births are not retained, so an infrastructure whose host application
  publishes no STATE and whose edge nodes are idle during the window (two
  seconds) is reported as no match. A broker whose ACLs refuse the
  subscriptions is reported as no match. Each scan of an MQTT broker without
  Sparkplug traffic waits the whole window.
- **IEEE 2030.5**: Go's TLS has no `TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8`, so
  detection reads the server's plaintext flight without completing a
  handshake. Without a device certificate the data model cannot be read; a
  server that chooses CCM_8 is detected but GET /dcap is not read.
- **Proxy** (`otprobe --proxy`): SOCKS5 CONNECT without authentication
  only; UDP probes (BACnet, PROFINET, EtherNet/IP and KNX over UDP) cannot go
  through it, and an HTTP proxy is not supported.
- **Below `MatchThreshold`** (0.50) a result is a hint, not a match.

## Decision points and facts

What the application can decide and observe, and where that ends
([SECURITY.md](SECURITY.md#decision-points),
[OBSERVABILITY.md](OBSERVABILITY.md#probe-facts)):

- **Per step, tables only.** `Authorize` decides a whole probe. The steps
  within one (an identity request, a read-only read, STARTDT) are decided by
  `Mode`, `MaxIntrusiveness` and `iec104.Fingerprinter.StartDT`, not by a
  callback per request: a probe that is allowed sends every step those
  tables allow.
- **Direct calls.** A fingerprinter called without the engine
  (`fp.Detect`) asks no `Authorize` and reports no facts; its `Options`
  (dialer, mode, intrusiveness) apply.
- **Own dialling.** A fingerprinter of the application's own that does not
  dial through `Options.Dial` bypasses the dialer and is not counted.
- **Stages.** `Written` counts octets the operating system accepted, not
  octets the device received; no fact says what a device did with a probe.
- **Bounds of a protocol.** The facts count the transport's bounds (stray
  datagrams, read and trace bounds). The bounds of each fingerprinter
  (SECURITY.md, "Resource limits": Modbus "more follows", MQTT packets in a
  window, …) end a probe as documented there and are not reported as facts.
- **No dry run in the CLI.** `Engine.Plan` returns what a scan would
  consider; `otprobe` has no flag for it yet.
- **Observations arrive later, and may be dropped.** `OnProbe`,
  `Observer.OnResult` and the `Logger` are delivered on the engine's
  observation lanes (since v0.15.0; the facts on their own since v0.19.0): they can arrive after `Scan` returned,
  and an observer that is slow for long enough loses observations, which
  are counted (`DroppedFacts`, `DroppedObservations`) and not repeated.
  With `Trace`, an `OnResult` call is also dropped while the lane holds
  32 MiB of exchanges for the results waiting for it (since v0.18.0): the
  results `Scan` and `Detect` return keep their traces.
  `Engine.Flush` waits for what was queued, each delivery at most its
  bound. An audit trail that must not miss a probe belongs in
  `Observer.OnStart`, which the probe waits for.
- **A fingerprinter's log lines are formatted when they are logged.**
  `Options.Logger` formats each line on the fingerprinter's goroutine
  before it queues it, and cuts it to 4096 octets. A `Logger` of
  `NewSlogLogger` is the exception: a line at a level its handler was not
  enabled for at the last check is dropped before it is formatted (since
  v0.16.0). Any other `Logger` that discards a level still pays for
  formatting its lines. Leave `EngineConfig.Logger` nil, or `NopLogger()`,
  when no output is wanted.
- **No drain of abandoned calls.** The engine has no `Close`. `Flush`
  waits for observations; abandoned probes, decisions and observations
  are known only through `Stats().Abandoned` until they return, and
  afterwards through `AbandonedTotal`.
- **`MaxAbandoned` is checked when a probe starts.** A unit is taken when a
  call is abandoned, so calls that were running when a category filled can
  still be abandoned: the count can exceed the bound by the number of
  probes running at that moment, which concurrent `Scan`s on one engine do
  not bound. The session hook of a built-in fingerprinter
  (`Options.AfterFunc`) is admitted when the session arms it and takes its
  unit when it runs, at the same instant as its probe: one more per open
  session. The observations' count does not exceed its bound.
- **`MaxConcurrency` after an early stop.** In a parallel scan, a probe the
  early stop cancelled gives its slot back when the engine stops waiting
  for it; a fingerprinter of the application's that ignores its context may
  still hold its connection while a refinement starts.
- **Abandoned or timed out at the deadline.** A probe still in I/O when its
  context ends is usually reported as abandoned (`ErrAbandoned`), not as a
  timeout, although a built-in fingerprinter ends at once: the engine stops
  waiting as soon as the context ends. Both wrap the context's error.

## Effect on the target

Probing is active network traffic: probes may raise alerts in OT intrusion
detection systems, and some open protocol state before the connection is
closed (S7 Setup Communication, the MMS association, the OPC UA secure
channel and the EtherNet/IP session of identify mode, the OCPP WebSocket
upgrade, the MQTT CONNECT and, for Sparkplug B and MQTT identify, QoS 0
subscriptions in a clean session the broker discards on DISCONNECT;
CANopen identify sends SDO uploads on the bus). See
[SECURITY.md](SECURITY.md) for the list, `--safe` and the pacing options.

**IEC 60870-5-104.** By default the probe sends TESTFR only, and identify
mode reports no identity: the common address and the ASDU types are read
only with the option that starts data transfer
(`iec104.Fingerprinter.StartDT`, `otprobe --iec104-startdt`). That option
takes data transfer, and the events it acknowledges, from a control centre
connected to the station ([FINGERPRINTS.md](FINGERPRINTS.md)).
