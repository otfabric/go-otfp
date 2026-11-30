// SPDX-License-Identifier: MIT

package core

import (
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/otfabric/go-otfp/internal/tlsx"
)

// DefaultTimeout is the per-operation timeout used when Target.Timeout is
// zero.
const DefaultTimeout = 3 * time.Second

// Target is the endpoint to fingerprint.
type Target struct {
	// Host is an IP address or a host name. It holds no space, control
	// character or "/": the web fingerprinters send it in a Host header.
	Host string

	// Port is the TCP or UDP port.
	Port int

	// Network restricts detection to fingerprinters of one transport. The
	// zero value is TCP. Use UDP to probe BACnet/IP, the EtherNet/IP
	// ListIdentity service on UDP or PROFINET's DCE/RPC endpoint.
	Network Network

	// Timeout bounds each dial, write and read of a fingerprinter. The
	// zero value is DefaultTimeout.
	Timeout time.Duration

	// TLS, when non-nil, makes TCP fingerprinters run over TLS with this
	// configuration: Modbus/TCP Security, IEC 62351-3 for IEC 104 and
	// DNP3, EtherNet/IP over TLS, OCPP over wss://, OpenADR over HTTPS.
	// ServerName defaults to Host. Its verification applies: with a
	// configuration that verifies, a fingerprinter sends nothing over a
	// connection whose server certificate does not verify. IEEE 2030.5
	// first reads the server's plaintext TLS flight to its own ClientHello,
	// which verifies nothing, and makes its GET /dcap over a handshake
	// with a clone of this configuration that presents no client
	// certificate. ParseTarget's tls:// scheme does not verify.
	TLS *tls.Config

	// Path, when set, overrides the WebSocket path OCPP tries first. The
	// IEEE 2030.5 and OpenADR fingerprinters probe their standard paths and
	// ignore it. It is the path of an HTTP request line as it is sent
	// (percent-encoded where needed, a query allowed): it starts with "/"
	// and holds no space and no control character.
	Path string
}

// EffectiveTimeout returns Timeout, or DefaultTimeout when it is zero.
func (t Target) EffectiveTimeout() time.Duration {
	if t.Timeout <= 0 {
		return DefaultTimeout
	}
	return t.Timeout
}

// Addr returns the target as "host:port", with IPv6 addresses bracketed.
func (t Target) Addr() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
}

// String returns network://host:port, e.g. "tcp://10.0.0.5:502", with
// "+tls" appended to the scheme when TLS is set.
func (t Target) String() string {
	scheme := t.Network.String()
	if t.TLS != nil && t.Network == TCP {
		scheme += "+tls"
	}
	return scheme + "://" + t.Addr()
}

// Validate reports the first malformed field: an empty Host or one that
// holds a space, a control character or "/", a Port outside 1..65535, a
// negative Timeout, an unknown Network, TLS on UDP, or a Path that does not
// start with "/" or holds a space or a control character.
func (t Target) Validate() error {
	if t.Host == "" {
		return fmt.Errorf("empty host")
	}
	if strings.ContainsFunc(t.Host, func(r rune) bool { return r <= ' ' || r == '/' || unicode.IsControl(r) }) {
		return fmt.Errorf("host %q holds a space, a control character or a slash", t.Host)
	}
	if t.Path != "" && (t.Path[0] != '/' || strings.ContainsFunc(t.Path, func(r rune) bool { return r <= ' ' || unicode.IsControl(r) })) {
		return fmt.Errorf("path %q must start with / and hold no space or control character", t.Path)
	}
	if t.Port < 1 || t.Port > 65535 {
		return fmt.Errorf("port %d out of range 1..65535", t.Port)
	}
	if t.Timeout < 0 {
		return fmt.Errorf("negative timeout %v", t.Timeout)
	}
	switch t.Network {
	case TCP:
	case UDP:
		if t.TLS != nil {
			return fmt.Errorf("TLS is not supported over UDP")
		}
	default:
		return fmt.Errorf("unknown network %d", t.Network)
	}
	return nil
}

// ParseTarget parses "host:port", "[v6]:port" or "network://host:port"
// where network is tcp, udp or tls (TCP with a default TLS configuration
// that does not verify the server certificate, as fingerprinting needs).
func ParseTarget(s string) (Target, error) {
	var t Target
	if i := indexScheme(s); i >= 0 {
		switch s[:i] {
		case "tcp":
		case "udp":
			t.Network = UDP
		case "tls", "tcp+tls":
			t.TLS = tlsx.Fingerprint()
		default:
			return Target{}, fmt.Errorf("unknown scheme %q (want tcp, udp or tls)", s[:i])
		}
		s = s[i+3:]
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return Target{}, fmt.Errorf("target %q: %w", s, err)
	}
	p, err := strconv.Atoi(port)
	if err != nil {
		return Target{}, fmt.Errorf("target %q: port %q is not a number", s, port)
	}
	t.Host, t.Port = host, p
	return t, t.Validate()
}

func indexScheme(s string) int {
	for i := 0; i+2 < len(s); i++ {
		if s[i] == ':' {
			if s[i+1] == '/' && s[i+2] == '/' {
				return i
			}
			return -1
		}
	}
	return -1
}
