package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"testing"
	"time"
)

// TestGeneratedCertificate checks the certificate the server makes for itself (and
// writes with -cert-out): it names the host from -addr/-domain and verifies as its
// own trust root for TLS server auth, which is how a client such as the conformance
// validator (NODE_EXTRA_CA_CERTS) trusts the example server.
func TestGeneratedCertificate(t *testing.T) {
	for _, tc := range []struct {
		hostPort string
		wantIP   net.IP
		wantDNS  string
	}{
		{hostPort: "127.0.0.1:8443", wantIP: net.ParseIP("127.0.0.1")},
		{hostPort: "[::1]:8443", wantIP: net.ParseIP("::1")},
		{hostPort: "shop.test:8443", wantDNS: "shop.test"},
		{hostPort: "shop.test", wantDNS: "shop.test"},
	} {
		t.Run(tc.hostPort, func(t *testing.T) {
			_, certPEM, err := generateSelfSignedCert(tc.hostPort)
			if err != nil {
				t.Fatal(err)
			}
			cert := parseCertPEM(t, certPEM)
			name := tc.wantDNS
			if tc.wantIP != nil {
				name = tc.wantIP.String()
				if !slices.ContainsFunc(cert.IPAddresses, tc.wantIP.Equal) || len(cert.DNSNames) != 0 {
					t.Fatalf("IP SANs = %v, DNS SANs = %v, want IP SAN %v only", cert.IPAddresses, cert.DNSNames, tc.wantIP)
				}
			} else if !slices.Equal(cert.DNSNames, []string{tc.wantDNS}) || len(cert.IPAddresses) != 0 {
				t.Fatalf("DNS SANs = %v, IP SANs = %v, want DNS SAN %q only", cert.DNSNames, cert.IPAddresses, tc.wantDNS)
			}
			roots := x509.NewCertPool()
			roots.AddCert(cert)
			if _, err := cert.Verify(x509.VerifyOptions{
				DNSName:   name,
				Roots:     roots,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}); err != nil {
				t.Fatalf("certificate does not verify as its own root for %q: %v", name, err)
			}
		})
	}
}

// TestGeneratedCertificateServesTLS serves HTTPS with the generated certificate on a
// loopback listener, as main does, and checks that a client trusting only the PEM
// that -cert-out writes connects, while one using the system roots is refused.
func TestGeneratedCertificateServesTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsCert, certPEM, err := generateSelfSignedCert(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }),
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS12},
		ErrorLog:          log.New(io.Discard, "", 0), // the refused handshake below is expected
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	target := "https://" + ln.Addr().String() + "/"

	get := func(roots *x509.CertPool) error {
		client := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				Proxy:           nil,
				TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			},
		}
		defer client.CloseIdleConnections()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK || string(body) != "ok" {
			t.Fatalf("GET %s = %d %q", target, resp.StatusCode, body)
		}
		return nil
	}

	trusted := x509.NewCertPool()
	if !trusted.AppendCertsFromPEM(certPEM) {
		t.Fatal("-cert-out PEM holds no certificate")
	}
	if err := get(trusted); err != nil {
		t.Fatalf("client trusting the -cert-out certificate: %v", err)
	}
	err = get(nil) // system roots
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); !ok {
		t.Fatalf("client using the system roots: error = %v, want a certificate verification error", err)
	}
}

func parseCertPEM(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	block, rest := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		t.Fatalf("-cert-out PEM = %q, want exactly one CERTIFICATE block", certPEM)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
