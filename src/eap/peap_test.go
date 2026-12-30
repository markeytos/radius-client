/*
Copyright © 2026 Keytos alan@keytos.io

Test the start of the PEAP tunnel against an in-process server
*/
package eap

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"testing"

	eaptls "github.com/markeytos/radius-client/src/eap/tls"
)

func TestPEAPFirstTunneledMessage(t *testing.T) {
	pki := newTestPKI(t)
	for _, tc := range []struct {
		name         string
		withFinished bool
		messageSize  int
	}{
		{"after the acknowledgement", false, 0},
		{"with the Finished", true, 0},
		{"with the Finished, larger than one TLS read", true, 1500},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tunnel := newFakeEAPTunnel(0)
			serverErr := make(chan error, 1)
			go func() {
				err := servePEAPStart(tunnel, pki.server, tc.withFinished, tc.messageSize)
				if err != nil {
					tunnel.fail()
				}
				serverErr <- err
			}()

			peap, err := CreatePEAP(NewSession(tunnel, "anonymous", false), pki.caPath, "1.2", testServerName, "", false)
			if err == nil {
				err = NewSession(peap, "inner", true).start(TypeMsCHAPv2)
			}
			if serr := <-serverErr; serr != nil {
				t.Fatalf("server: %v (client: %v)", serr, err)
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

// servePEAPStart runs a session up to the first request of the inner method
func servePEAPStart(tunnel *fakeEAPTunnel, cert tls.Certificate, withFinished bool, messageSize int) error {
	id := uint8(1)
	send := func(content *Content) error {
		id++
		return tunnel.send(newDatagram(&Header{Code: CodeRequest, Identifier: id, Length: 4}, content))
	}
	if _, err := tunnel.recv(); err != nil {
		return err
	}
	if err := send(&Content{Type: TypePEAP, Data: []byte{byte(eaptls.FlagsStart)}}); err != nil {
		return err
	}

	transport := &tlsServerTransport{
		send: func(b []byte) error {
			return send(&Content{Type: TypePEAP, Data: append([]byte{0}, b...)})
		},
		recv: func() ([]byte, error) {
			d, err := tunnel.recv()
			if err != nil {
				return nil, err
			}
			data, err := eaptls.CreateDataFromBuffer(d.Content.Data)
			if err != nil {
				return nil, err
			}
			return data.Data, nil
		},
	}
	conn := tls.Server(transport, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		// keeps the large request in one record
		DynamicRecordSizingDisabled: true,
	})
	if err := conn.Handshake(); err != nil {
		return err
	}
	if !withFinished {
		if err := transport.awaitAck(tls.VersionTLS12); err != nil {
			return err
		}
	}

	identityRequest := append([]byte{byte(TypeIdentity)}, make([]byte, messageSize)...)
	if _, err := conn.Write(identityRequest); err != nil {
		return err
	}
	b := make([]byte, 100)
	n, err := conn.Read(b)
	if err != nil {
		return err
	}
	if want := append([]byte{byte(TypeIdentity)}, "inner"...); !bytes.Equal(b[:n], want) {
		return fmt.Errorf("expected identity %q, got %q", want, b[:n])
	}
	if _, err := conn.Write([]byte{byte(TypeMsCHAPv2), 1}); err != nil {
		return err
	}
	return transport.flush()
}
