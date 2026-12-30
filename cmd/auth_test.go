/*
Copyright © 2026 Keytos alan@keytos.io

Test the MAB device Wi-Fi key checks end to end, by running the client against
a server in this process
*/
package cmd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	runClientEnv = "RADIUS_CLIENT_TEST_RUN"
	testSecret   = "testing123"
	testMAC      = "00-11-22-33-44-55"
	testKey      = "sensor-1-passphrase"
	testKey63    = "abcdefghijklmnopqrstuvwxyz ABCDEFGHIJKLMNOPQRSTUVWXYZ 012345678"
)

// The client keeps its flags in package variables, so each run gets a process
// of its own, which also shows the exit code a script would see.
func TestMain(m *testing.M) {
	if os.Getenv(runClientEnv) != "" {
		Execute()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func runClient(t *testing.T, args ...string) (exitCode int, output string) {
	t.Helper()
	c := exec.Command(os.Args[0], args...)
	c.Env = append(os.Environ(), runClientEnv+"=1")
	out, err := c.CombinedOutput()
	if _, ok := err.(*exec.ExitError); err != nil && !ok {
		t.Fatalf("could not run client: %v", err)
	}
	return c.ProcessState.ExitCode(), string(out)
}

// reply builds the attributes of an Access-Accept, already in wire format
type reply func(secret string, reqauth []byte) []byte

func attribute(t byte, v []byte) []byte {
	return append([]byte{t, byte(len(v) + 2)}, v...)
}

func ciscoAVPair(v string) []byte {
	return attribute(26, append([]byte{0, 0, 0, 9}, attribute(1, []byte(v))...))
}

func ciscoKey(key string) reply {
	return func(string, []byte) []byte {
		return append(ciscoAVPair("psk-mode=ascii"), ciscoAVPair("psk="+key)...)
	}
}

// tunnelKey encrypts key as RFC 2868 section 3.5 defines
func tunnelKey(tag byte, key string) reply {
	return func(secret string, reqauth []byte) []byte {
		salt := []byte{0x9c, 0x41}
		p := append([]byte{byte(len(key))}, key...)
		for len(p)%16 != 0 {
			p = append(p, 0)
		}
		v := append([]byte{tag}, salt...)
		last := append(append([]byte{}, reqauth...), salt...)
		for i := 0; i < len(p); i += 16 {
			b := md5.Sum(append([]byte(secret), last...))
			for j := range b {
				b[j] ^= p[i+j]
			}
			last = b[:]
			v = append(v, last...)
		}
		return attribute(69, v)
	}
}

func replies(rs ...reply) reply {
	return func(secret string, reqauth []byte) (attrs []byte) {
		for _, r := range rs {
			attrs = append(attrs, r(secret, reqauth)...)
		}
		return
	}
}

func raw(b []byte) reply {
	return func(string, []byte) []byte { return b }
}

func accessAccept(req []byte, secret string, r reply) []byte {
	attrs := r(secret, req[4:20])
	resp := append([]byte{2, req[1], 0, 0}, req[4:20]...)
	resp = append(resp, attrs...)
	binary.BigEndian.PutUint16(resp[2:], uint16(len(resp)))
	auth := md5.Sum(append(append([]byte{}, resp...), secret...))
	copy(resp[4:], auth[:])
	return resp
}

// runUDP runs the client against a RADIUS/UDP server that answers with r, and
// returns the last request the server read too.
func runUDP(t *testing.T, r reply, protocol string, flags ...string) (exitCode int, output string, request []byte) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("could not listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		b := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFrom(b)
			if err != nil {
				return
			}
			request = append([]byte{}, b[:n]...)
			_, _ = conn.WriteTo(accessAccept(request, testSecret, r), addr)
		}
	}()
	port := conn.LocalAddr().(*net.UDPAddr).Port
	args := []string{"authentication", "udp", "127.0.0.1", testSecret, protocol, "--mac", testMAC, "--udp-auth-port", strconv.Itoa(port), "--udp-timeout", "2s"}
	exitCode, output = runClient(t, append(append(args, "--min-send-jitter", "0s", "--max-send-jitter", "0s"), flags...)...)
	_ = conn.Close()
	<-done
	return
}

// runTLS does the same over RADIUS/TLS, where the secret is always radsec
func runTLS(t *testing.T, r reply, flags ...string) (exitCode int, output string) {
	t.Helper()
	certPath, cert, pool := newTestCertificate(t)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
	if err != nil {
		t.Fatalf("could not listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		req := make([]byte, 20)
		if _, err := io.ReadFull(conn, req); err != nil {
			return
		}
		req = append(req, make([]byte, int(binary.BigEndian.Uint16(req[2:]))-20)...)
		if _, err := io.ReadFull(conn, req[20:]); err != nil {
			return
		}
		_, _ = conn.Write(accessAccept(req, "radsec", r))
		// leave closing to the client, so that the reply is not cut short
		_, _ = conn.Read(make([]byte, 1))
	}()
	args := []string{"authentication", "tls", l.Addr().String(), certPath, certPath, "mab", "--mac", testMAC, "--tls-timeout", "5s"}
	exitCode, output = runClient(t, append(append(args, "--min-send-jitter", "0s", "--max-send-jitter", "0s"), flags...)...)
	_ = l.Close()
	<-done
	return
}

// newTestCertificate creates a self-signed certificate that serves as the CA,
// the server certificate and the client certificate
func newTestCertificate(t *testing.T) (path string, cert tls.Certificate, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("could not generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "radius-client test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("could not create certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("could not marshal key: %v", err)
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	b = append(b, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
	path = filepath.Join(t.TempDir(), "test.pem")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatalf("could not write certificate: %v", err)
	}
	cert, err = tls.X509KeyPair(b, b)
	if err != nil {
		t.Fatalf("could not load certificate: %v", err)
	}
	pool = x509.NewCertPool()
	pool.AppendCertsFromPEM(b)
	return
}

func TestMABWifiKey(t *testing.T) {
	expect := func(key string, flags ...string) []string {
		return append([]string{"--wifi-key-to-recv", key}, flags...)
	}
	tests := []struct {
		name  string
		reply reply
		flags []string
		// part of the error the client must fail with, empty if it must succeed
		err string
	}{
		{"cisco", ciscoKey(testKey), expect(testKey), ""},
		{"cisco as cisco", ciscoKey(testKey), expect(testKey, "--wifi-key-format", "cisco-avpair"), ""},
		{"cisco 63 characters", ciscoKey(testKey63), expect(testKey63), ""},
		{"tunnel password tagged", tunnelKey(1, testKey), expect(testKey), ""},
		{"tunnel password untagged", tunnelKey(0, testKey), expect(testKey, "--wifi-key-format", "tunnel-password"), ""},
		{"tunnel password 63 characters", tunnelKey(0, testKey63), expect(testKey63), ""},
		{"both", replies(ciscoKey(testKey), tunnelKey(0, testKey)), expect(testKey, "--wifi-key-format", "both"), ""},
		{"none", raw(nil), []string{"--no-wifi-key-to-recv"}, ""},
		{"key not checked by default", ciscoKey(testKey), nil, ""},

		{"cisco wrong key", ciscoKey("another-passphrase"), expect(testKey), "not the one expected"},
		{"tunnel password wrong key", tunnelKey(0, "another-passphrase"), expect(testKey), "not the one expected"},
		{"missing key", raw(nil), expect(testKey), "none was received"},
		{"wrong format", ciscoKey(testKey), expect(testKey, "--wifi-key-format", "tunnel-password"), "expected format tunnel-password but received cisco-avpair"},
		{"formats disagree", replies(ciscoKey(testKey), tunnelKey(0, "another-passphrase")), expect(testKey), "different keys"},
		{"malformed tunnel password", raw(attribute(69, []byte{0, 0x80, 1, 2})), expect(testKey), "malformed Tunnel-Password"},
		{"attribute past the end", raw([]byte{69, 40, 0}), expect(testKey), "shorter than noted length"},
		{"unexpected cisco key", ciscoKey(testKey), []string{"--no-wifi-key-to-recv"}, "expected no key"},
		{"unexpected tunnel password", tunnelKey(0, testKey), []string{"--no-wifi-key-to-recv"}, "expected no key"},
	}
	for _, test := range tests {
		check := func(t *testing.T, exitCode int, output string) {
			if test.err == "" && exitCode != 0 {
				t.Fatalf("client failed with exit code %d: %s", exitCode, output)
			}
			if test.err != "" && (exitCode != 1 || !strings.Contains(output, test.err)) {
				t.Fatalf("expected exit code 1 and error %q, got exit code %d: %s", test.err, exitCode, output)
			}
			for _, key := range []string{testKey, testKey63, "another-passphrase"} {
				if strings.Contains(output, key) {
					t.Fatalf("client printed a key: %s", output)
				}
			}
		}
		t.Run("udp "+test.name, func(t *testing.T) {
			exitCode, output, _ := runUDP(t, test.reply, "mab", test.flags...)
			check(t, exitCode, output)
		})
		t.Run("tls "+test.name, func(t *testing.T) {
			exitCode, output := runTLS(t, test.reply, test.flags...)
			check(t, exitCode, output)
		})
	}
}

// Over RADIUS/TLS a server must encrypt with the fixed secret radsec
func TestMABWifiKeyTLSWithAnotherSecret(t *testing.T) {
	r := func(_ string, reqauth []byte) []byte { return tunnelKey(0, testKey)(testSecret, reqauth) }
	exitCode, output := runTLS(t, r, "--wifi-key-to-recv", testKey)
	if exitCode != 1 || !strings.Contains(output, "another secret") {
		t.Fatalf("expected a decryption error, got exit code %d: %s", exitCode, output)
	}
}

// The attributes that tell a wireless join from a wired one are sent with the
// existing attribute flag
func TestMABWirelessAttributes(t *testing.T) {
	exitCode, output, request := runUDP(t, ciscoKey(testKey), "mab", "--wifi-key-to-recv", testKey,
		"--attrs-to-send", "Service-Type:Call Check",
		"--attrs-to-send", "NAS-Port-Type:Wireless - IEEE 802.11",
		"--attrs-to-send", "Called-Station-Id:AA-BB-CC-DD-EE-FF:Example SSID",
		"--attrs-to-send", "Calling-Station-Id:"+testMAC,
		"--attrs-to-send", "Cisco-AVPair:cisco-wlan-ssid=Example SSID",
	)
	if exitCode != 0 {
		t.Fatalf("client failed with exit code %d: %s", exitCode, output)
	}
	for _, a := range [][]byte{
		attribute(1, []byte(testMAC)),
		attribute(6, []byte{0, 0, 0, 10}),
		attribute(61, []byte{0, 0, 0, 19}),
		attribute(30, []byte("AA-BB-CC-DD-EE-FF:Example SSID")),
		attribute(31, []byte(testMAC)),
		ciscoAVPair("cisco-wlan-ssid=Example SSID"),
	} {
		if !bytes.Contains(request, a) {
			t.Fatalf("attribute %x was not sent in %x", a, request)
		}
	}
}

// Some access points send the MAC address as the password too
func TestPAPWifiKey(t *testing.T) {
	login := []string{"--username", testMAC, "--password", testMAC}
	tests := []struct {
		name  string
		reply reply
		flags []string
		// part of the error the client must fail with, empty if it must succeed
		err string
	}{
		{"key", tunnelKey(0, testKey), []string{"--wifi-key-to-recv", testKey}, ""},
		{"wrong key", tunnelKey(0, "another-passphrase"), []string{"--wifi-key-to-recv", testKey}, "not the one expected"},
		{"missing key", raw(nil), []string{"--wifi-key-to-recv", testKey}, "none was received"},
		{"none", raw(nil), []string{"--no-wifi-key-to-recv"}, ""},
		{"unexpected key", tunnelKey(0, testKey), []string{"--no-wifi-key-to-recv"}, "expected no key"},
		{"key not checked by default", tunnelKey(0, testKey), nil, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			exitCode, output, _ := runUDP(t, test.reply, "pap", append(append([]string{}, login...), test.flags...)...)
			if test.err == "" && exitCode != 0 {
				t.Fatalf("client failed with exit code %d: %s", exitCode, output)
			}
			if test.err != "" && (exitCode != 1 || !strings.Contains(output, test.err)) {
				t.Fatalf("expected exit code 1 and error %q, got exit code %d: %s", test.err, exitCode, output)
			}
		})
	}
}

func TestInvalidWifiKeyFlags(t *testing.T) {
	tests := []struct {
		name     string
		protocol string
		flags    []string
		err      string
	}{
		{"empty key", "mab", []string{"--wifi-key-to-recv", ""}, "0 bytes long"},
		{"short key", "mab", []string{"--wifi-key-to-recv", "seven-7"}, "7 bytes long"},
		{"long key", "mab", []string{"--wifi-key-to-recv", testKey63 + "9"}, "64 bytes long"},
		{"unknown format", "mab", []string{"--wifi-key-to-recv", testKey, "--wifi-key-format", "aruba"}, "invalid Wi-Fi key format"},
		{"format without key", "mab", []string{"--wifi-key-format", "both"}, "requires flag"},
		{"key and no key", "mab", []string{"--wifi-key-to-recv", testKey, "--no-wifi-key-to-recv"}, "none of the others can be"},
		{"another protocol", "mab-eap-md5", []string{"--wifi-key-to-recv", testKey}, "only supported by protocols"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			exitCode, output, request := runUDP(t, ciscoKey(testKey), test.protocol, test.flags...)
			if exitCode != 1 || !strings.Contains(output, test.err) {
				t.Fatalf("expected exit code 1 and error %q, got exit code %d: %s", test.err, exitCode, output)
			}
			if request != nil {
				t.Fatalf("a request was sent with invalid flags")
			}
		})
	}
}
