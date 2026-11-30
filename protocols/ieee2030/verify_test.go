// SPDX-License-Identifier: MIT

package ieee2030

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"slices"
	"testing"

	"github.com/otfabric/go-otfp/core"
)

const verifiedDcap = "HTTP/1.1 200 OK\r\nContent-Type: application/sep+xml\r\nContent-Length: 96\r\nConnection: close\r\n\r\n" +
	`<DeviceCapability xmlns="urn:ieee:std:2030.5:ns" href="/dcap" pollRate="900"><TimeLink href="/tm"/></DeviceCapability>`

// The /dcap handshake keeps the verification of the caller's Target.TLS:
// a server certificate it does not verify gets no GET /dcap; one it
// verifies does.
func TestDcapKeepsTheCallersVerification(t *testing.T) {
	cert := ecdsaCert(t)
	tg := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, verifiedDcap)

	tg.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "127.0.0.1", RootCAs: x509.NewCertPool()}
	r, err := New().Detect(context.Background(), tg, core.Options{Trace: true})
	if err != nil || r.Variant != "" || !slices.Contains(r.Evidence, "server certificate not verified with the target's TLS configuration: GET /dcap not sent") {
		t.Fatalf("unverified: %v %v %q", r, err, r.Evidence)
	}
	for _, x := range r.Exchanges {
		if x.Label == "dcap" {
			t.Fatalf("GET /dcap sent over an unverified connection: %+v", x)
		}
	}

	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	tg.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "127.0.0.1", RootCAs: roots, Certificates: []tls.Certificate{cert}}
	r, err = New().Detect(context.Background(), tg, core.Options{})
	if err != nil || r.Variant != "IEEE 2030.5" || r.Confidence != core.ConfidenceCertain {
		t.Fatalf("verified: %v %v", r, err)
	}
}

// The configuration is a clone of the caller's, without its client
// certificates.
func TestDcapConfigFromTheCaller(t *testing.T) {
	caller := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: x509.NewCertPool(), Certificates: []tls.Certificate{{}}}
	cfg := dcapConfig(caller, "utility.example")
	if cfg == caller || cfg.InsecureSkipVerify || cfg.RootCAs != caller.RootCAs || cfg.MinVersion != tls.VersionTLS13 ||
		cfg.Certificates != nil || cfg.ServerName != "utility.example" || len(caller.Certificates) != 1 || caller.ServerName != "" {
		t.Fatalf("%+v", cfg)
	}
}
