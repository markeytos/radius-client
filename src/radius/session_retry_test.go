/*
Copyright © 2026 Keytos alan@keytos.io

Test how a session handles late, duplicate and lost responses
*/
package radius

import (
	"crypto/md5"
	"net"
	"testing"
	"time"
)

func testAccept(t *testing.T, req *Datagram, secret string) []byte {
	t.Helper()
	d, err := newDatagram(&Header{Code: CodeAccessAccept, Identifier: req.Header.Identifier, Authenticator: req.Header.Authenticator}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := md5.New()
	if _, err := d.WriteTo(h); err != nil {
		t.Fatal(err)
	}
	h.Write([]byte(secret))
	copy(d.Header.Authenticator[:], h.Sum(nil))
	b := make([]byte, 0, headerLen)
	b = append(b, byte(d.Header.Code), d.Header.Identifier, 0, headerLen)
	return append(b, d.Header.Authenticator[:]...)
}

// A server that answers every request with `copies` responses, after ignoring
// the first `lost` requests. It reports how many requests arrived.
func runExchanges(t *testing.T, exchanges, copies, lost int) int {
	t.Helper()
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	received := make(chan int, 1)
	go func() {
		n := 0
		defer func() { received <- n }()
		b := make([]byte, DatagramMaxLen)
		for {
			rn, addr, err := server.ReadFrom(b)
			if err != nil {
				return
			}
			n++
			if n <= lost {
				continue
			}
			req := &Datagram{Header: &Header{Identifier: b[1]}}
			copy(req.Header.Authenticator[:], b[4:rn])
			for range copies {
				_, _ = server.WriteTo(testAccept(t, req, "secret"), addr)
			}
		}
	}()
	conn, err := net.Dial("udp", server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	s, err := newSession(conn, "secret", 200*time.Millisecond, 0, 0, 3, 1500, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := range exchanges {
		wd, err := s.newRequestDatagram(CodeAccessRequest)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.WriteReadDatagram(wd, &Datagram{}); err != nil {
			t.Fatalf("exchange %d: %v", i, err)
		}
	}
	_ = conn.Close()
	time.Sleep(50 * time.Millisecond)
	_ = server.Close()
	return <-received
}

func TestDuplicateResponsesAreNotAnsweredWithResends(t *testing.T) {
	if got := runExchanges(t, 6, 2, 0); got != 6 {
		t.Fatalf("server received %d requests, want 6", got)
	}
}

func TestLostRequestIsResentOnce(t *testing.T) {
	if got := runExchanges(t, 3, 1, 1); got != 4 {
		t.Fatalf("server received %d requests, want 4", got)
	}
}
