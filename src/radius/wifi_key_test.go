/*
Copyright © 2026 Keytos alan@keytos.io

Test reading the device Wi-Fi key out of an Access-Accept
*/
package radius

import (
	"encoding/hex"
	"strings"
	"testing"
)

const (
	testWifiKey   = "sensor-1"
	testWifiKey63 = "abcdefghijklmnopqrstuvwxyz ABCDEFGHIJKLMNOPQRSTUVWXYZ 012345678"
)

// The Tunnel-Password values below were computed outside of this client from
// the formula of RFC 2868 section 3.5, with a request authenticator of the
// bytes 0x00 to 0x0f and the shared secret testing123, unless noted.
const (
	// tag 0x01, testWifiKey
	testTunnelPassword = "0180013ad7612379755715fe27b06bb2ba15f3"
	// tag 0x1f, testWifiKey63, shared secret radsec
	testTunnelPassword63RadSec = "1fc0dedf22ad67def87db118fd4745463918668806e985e5388d5c0269a932a26494d2ea76e2f00125fe2a7f5e59a76ef4fcf725b08f3c8877aaf676ec423bd0232148"
	// tag 0x00, "correct horse battery staple"
	testTunnelPasswordOther = "00937c922c1215bd2aaa34c4977968ba6d0e2c538d565d3e968e58d875be4bb1906467"
)

func tunnelPassword(t *testing.T, v string) *Attribute {
	t.Helper()
	b, err := hex.DecodeString(v)
	if err != nil {
		t.Fatalf("invalid test vector: %v", err)
	}
	return &Attribute{Type: AttributeTypeTunnelPassword, Value: b}
}

func ciscoAVPairs(vs ...string) *Attribute {
	var vas []VendorSpecificAttribute
	for _, v := range vs {
		vas = append(vas, VendorSpecificAttribute{Type: VendorTypeCiscoAVPair, Value: []byte(v)})
	}
	return packedVendorSpecificAttribute(VendorIdCisco, vas...)
}

func wifiKeySession(secret string, attrs ...*Attribute) *AuthenticationSession {
	wh := &Header{Code: CodeAccessRequest}
	for i := range wh.Authenticator {
		wh.Authenticator[i] = byte(i)
	}
	return &AuthenticationSession{session: session{
		sharedSecret:        secret,
		lastWrittenDatagram: &Datagram{Header: wh},
		lastReadDatagram:    &Datagram{Header: &Header{Code: CodeAccessAccept}, Attributes: attrs},
	}}
}

func TestDecryptTunnelPassword(t *testing.T) {
	tests := []struct {
		name     string
		secret   string
		value    string
		expected string
	}{
		{"tagged", "testing123", testTunnelPassword, testWifiKey},
		{"untagged", "testing123", testTunnelPasswordOther, "correct horse battery staple"},
		{"fills one block", "testing123", "00a55a0fce7dc7a3e15858390c9a3d820157c5", "fifteen-chars-k"},
		{"just over one block", "testing123", "00ffff5255a049594c52ee41ac0560573a76657d8dcdc55e3485833b9368d696a67541", "sixteen-chars-ky"},
		{"63 characters over radsec", "radsec", testTunnelPassword63RadSec, testWifiKey63},
		// a tag above 0x1f is ignored, it is not part of the salt or password
		{"unused tag", "testing123", "ff" + testTunnelPassword[2:], testWifiKey},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := wifiKeySession(test.secret, tunnelPassword(t, test.value))
			got, err := decryptTunnelPassword(s.lastReadDatagram.Attributes[0].Value, test.secret, s.lastWrittenDatagram.Header.Authenticator[:])
			if err != nil {
				t.Fatalf("could not decrypt: %v", err)
			}
			if string(got) != test.expected {
				t.Fatalf("incorrect password.\nexpected: \t%s\ngot: \t\t%s", test.expected, got)
			}
			if err := s.VerifyWifiKey(test.expected, WifiKeyFormatTunnelPassword); err != nil {
				t.Fatalf("correct key was not accepted: %v", err)
			}
		})
	}
}

func TestVerifyWifiKeyFormats(t *testing.T) {
	cisco := []*Attribute{ciscoAVPairs("psk-mode=ascii"), ciscoAVPairs("psk=" + testWifiKey)}
	tunnel := []*Attribute{tunnelPassword(t, testTunnelPassword)}
	replies := map[WifiKeyFormat][]*Attribute{
		WifiKeyFormatCiscoAVPair:    cisco,
		WifiKeyFormatTunnelPassword: tunnel,
		WifiKeyFormatBoth:           {cisco[0], cisco[1], tunnel[0]},
	}
	for sent, attrs := range replies {
		for _, format := range []WifiKeyFormat{WifiKeyFormatAny, WifiKeyFormatCiscoAVPair, WifiKeyFormatTunnelPassword, WifiKeyFormatBoth} {
			err := wifiKeySession("testing123", attrs...).VerifyWifiKey(testWifiKey, format)
			if accepted := format == WifiKeyFormatAny || format == sent; accepted != (err == nil) {
				t.Fatalf("sent as %s, expected as %s: %v", sent, format, err)
			}
		}
	}
}

func TestVerifyWifiKeyAccepts(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		attrs []*Attribute
	}{
		{"pairs packed in one attribute, key first", testWifiKey, []*Attribute{ciscoAVPairs("psk="+testWifiKey, "psk-mode=ascii")}},
		{"other pairs around it", testWifiKey, []*Attribute{ciscoAVPairs("shell:priv-lvl=15", "psk-mode=ascii"), ciscoAVPairs("psk="+testWifiKey, "pskx=1")}},
		{"equals sign and spaces in the key", " a=b=c d ", []*Attribute{ciscoAVPairs("psk-mode=ascii", "psk= a=b=c d ")}},
		{"63 characters", testWifiKey63, []*Attribute{ciscoAVPairs("psk-mode=ascii", "psk="+testWifiKey63)}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := wifiKeySession("testing123", test.attrs...).VerifyWifiKey(test.key, WifiKeyFormatAny); err != nil {
				t.Fatalf("correct key was not accepted: %v", err)
			}
		})
	}
}

func TestVerifyWifiKeyRejects(t *testing.T) {
	mode := ciscoAVPairs("psk-mode=ascii")
	tests := []struct {
		name  string
		err   string
		attrs []*Attribute
	}{
		{"no key", "none was received", nil},
		{"wrong key in pair", "not the one expected", []*Attribute{mode, ciscoAVPairs("psk=sensor-2")}},
		{"wrong key in tunnel password", "not the one expected", []*Attribute{tunnelPassword(t, testTunnelPasswordOther)}},
		{"formats disagree", "hold different keys", []*Attribute{mode, ciscoAVPairs("psk=" + testWifiKey), tunnelPassword(t, testTunnelPasswordOther)}},

		{"psk without mode", "received 1 and 0", []*Attribute{ciscoAVPairs("psk=" + testWifiKey)}},
		{"mode without psk", "received 0 and 1", []*Attribute{mode}},
		{"psk twice", "received 2 and 1", []*Attribute{mode, ciscoAVPairs("psk="+testWifiKey, "psk="+testWifiKey)}},
		{"hex mode", "psk-mode must be ascii", []*Attribute{ciscoAVPairs("psk-mode=hex", "psk="+strings.Repeat("ab", 32))}},
		{"mode and psk swapped", "psk-mode must be ascii", []*Attribute{ciscoAVPairs("psk-mode="+testWifiKey, "psk=ascii")}},
		{"psk too short", "7 bytes long", []*Attribute{mode, ciscoAVPairs("psk=seven-7")}},
		{"psk too long", "64 bytes long", []*Attribute{mode, ciscoAVPairs("psk=" + strings.Repeat("a", 64))}},
		{"psk empty", "0 bytes long", []*Attribute{mode, ciscoAVPairs("psk")}},
		{"psk not printable", "position 9", []*Attribute{mode, ciscoAVPairs("psk=" + testWifiKey + "\x00")}},
		{"vendor length past the end", "vendor length does not fit", []*Attribute{{Type: AttributeTypeVendorSpecific, Value: []byte{0, 0, 0, 9, 1, 0x40, 'p', 's', 'k', '='}}}},
		{"vendor length too short", "vendor length does not fit", []*Attribute{{Type: AttributeTypeVendorSpecific, Value: []byte{0, 0, 0, 9, 1, 1, 'p', 's', 'k', '='}}}},
		{"no vendor attribute", "holds no vendor attribute", []*Attribute{{Type: AttributeTypeVendorSpecific, Value: []byte{0, 0, 0, 9}}}},
		{"no vendor ID", "too short", []*Attribute{{Type: AttributeTypeVendorSpecific, Value: []byte{0, 0, 9}}}},

		{"tunnel password empty", "value of 0 bytes", []*Attribute{tunnelPassword(t, "")}},
		{"tunnel password without string", "value of 3 bytes", []*Attribute{tunnelPassword(t, "008001")}},
		{"tunnel password without tag", "value of 18 bytes", []*Attribute{tunnelPassword(t, testTunnelPassword[2:])}},
		{"tunnel password truncated", "value of 18 bytes", []*Attribute{tunnelPassword(t, testTunnelPassword[:36])}},
		{"salt without its top bit", "most significant bit", []*Attribute{tunnelPassword(t, "000001279a04cfd5411a5d77844405fb39a3eb")}},
		{"salt used twice", "salt is used more than once", []*Attribute{tunnelPassword(t, testTunnelPassword), tunnelPassword(t, testTunnelPassword)}},
		{"tunnel passwords disagree", "several Tunnel-Password", []*Attribute{tunnelPassword(t, testTunnelPassword), tunnelPassword(t, testTunnelPasswordOther)}},
		{"password length too big", "password length of 16", []*Attribute{tunnelPassword(t, "00800122d7612379755715fe27b06bb2ba15f3")}},
		{"a whole block of padding", "password length of 8", []*Attribute{tunnelPassword(t, "0080013ad7612379755715fe27b06bb2ba15f3287154da411cf792ab5c654f8f748807")}},
		{"password empty", "0 bytes long", []*Attribute{tunnelPassword(t, "00800132a4044d0a1a2538cf27b06bb2ba15f3")}},
		{"password too short", "7 bytes long", []*Attribute{tunnelPassword(t, "00800135d7613b6f74080fcf27b06bb2ba15f3")}},
		{"password too long", "64 bytes long", []*Attribute{tunnelPassword(t, "00800172c5652c6b7b4459ae46d10ad3db7492c6a590e80c3377f8e439fb909594970ca63d4964c36c12998d5173429e10e96f2122351caa2276460bf92938bf3f333a3cc3c360c8dc4c29e5e950350349a4bd")}},
		{"password not printable", "position 7", []*Attribute{tunnelPassword(t, "0080013ad7612379755732fe27b06bb2ba15f3")}},
		{"another secret", "another secret", []*Attribute{tunnelPassword(t, testTunnelPassword63RadSec)}},

		// a good key does not make up for a malformed one next to it
		{"good pair, bad tunnel password", "malformed Tunnel-Password", []*Attribute{mode, ciscoAVPairs("psk=" + testWifiKey), tunnelPassword(t, "00")}},
		{"attribute length below two", "invalid attribute length", []*Attribute{tunnelPassword(t, testTunnelPassword), {Type: AttributeTypeClass, Value: make([]byte, 254)}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := wifiKeySession("testing123", test.attrs...).VerifyWifiKey(testWifiKey, WifiKeyFormatAny)
			if err == nil {
				t.Fatalf("expected an error")
			}
			if !strings.Contains(err.Error(), test.err) {
				t.Fatalf("incorrect error.\nexpected: \t%s\ngot: \t\t%v", test.err, err)
			}
			if strings.Contains(err.Error(), "sensor-") {
				t.Fatalf("error holds the key: %v", err)
			}
		})
	}
}

func TestVerifyNoWifiKey(t *testing.T) {
	tests := []struct {
		name  string
		valid bool
		attrs []*Attribute
	}{
		{"nothing", true, nil},
		{"other attributes", true, []*Attribute{ciscoAVPairs("shell:priv-lvl=15"), packedVendorSpecificAttribute(VendorIdAruba, VendorSpecificAttribute{Type: 1, Value: []byte("psk=" + testWifiKey)})}},
		{"psk pair", false, []*Attribute{ciscoAVPairs("psk=" + testWifiKey)}},
		{"psk pair behind another", false, []*Attribute{ciscoAVPairs("shell:priv-lvl=15", "psk="+testWifiKey)}},
		{"mode pair", false, []*Attribute{ciscoAVPairs("psk-mode=ascii")}},
		{"unusable psk pair", false, []*Attribute{ciscoAVPairs("psk=short")}},
		{"tunnel password", false, []*Attribute{tunnelPassword(t, testTunnelPassword)}},
		{"malformed tunnel password", false, []*Attribute{tunnelPassword(t, "00")}},
		{"malformed vendor attribute", false, []*Attribute{{Type: AttributeTypeVendorSpecific, Value: []byte{0, 0, 0, 9, 1, 0x40, 'p', 's', 'k', '='}}}},
		{"attribute length below two", false, []*Attribute{{Type: AttributeTypeClass, Value: make([]byte, 255)}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := wifiKeySession("testing123", test.attrs...).VerifyNoWifiKey()
			if test.valid != (err == nil) {
				t.Fatalf("unexpected outcome: %v", err)
			}
		})
	}
}

func TestVerifyWifiKeyNeedsAccessAccept(t *testing.T) {
	s := wifiKeySession("testing123", tunnelPassword(t, testTunnelPassword))
	s.lastReadDatagram.Header.Code = CodeAccessReject
	if s.VerifyWifiKey(testWifiKey, WifiKeyFormatAny) == nil || s.VerifyNoWifiKey() == nil {
		t.Fatalf("expected an error for an Access-Reject")
	}
	s.lastReadDatagram = nil
	if s.VerifyWifiKey(testWifiKey, WifiKeyFormatAny) == nil || s.VerifyNoWifiKey() == nil {
		t.Fatalf("expected an error before any datagram is read")
	}
}

// No value a server can send may panic.
func FuzzVerifyWifiKey(f *testing.F) {
	f.Add(byte(AttributeTypeTunnelPassword), []byte{0x00, 0x80, 0x01})
	f.Add(byte(AttributeTypeVendorSpecific), []byte{0x00, 0x00, 0x00, 0x09, 0x01, 0x06, 'p', 's', 'k', '='})
	f.Add(byte(AttributeTypeVendorSpecific), []byte{0x00})

	f.Fuzz(func(t *testing.T, at byte, b []byte) {
		s := wifiKeySession("testing123", &Attribute{Type: AttributeType(at), Value: b})
		_ = s.VerifyWifiKey(testWifiKey, WifiKeyFormatAny)
		_ = s.VerifyNoWifiKey()
	})
}
