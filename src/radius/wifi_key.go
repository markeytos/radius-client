/*
Copyright © 2026 Keytos alan@keytos.io

Read the device Wi-Fi key, also known as identity PSK (iPSK), out of
an Access-Accept.

Cisco Catalyst wireless controllers read it in the clear out of a pair of
Cisco-AVPair vendor attributes, `psk-mode=ascii` and `psk=<key>`. Cisco Meraki
access points read it out of a Tunnel-Password attribute, defined in RFC 2868
section 3.5, which is encrypted and has the following format

	 0                   1                   2                   3
	 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	|     Type      |    Length     |     Tag       |   Salt
	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	   Salt (cont)  |   String ...
	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
*/
package radius

import (
	"bytes"
	"crypto/md5"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"strings"
)

// A WPA passphrase is 8 to 63 printable ASCII characters. A key of 64 hex
// digits is not a passphrase but the PSK derived from one.
const (
	minWifiKeyLen = 8
	maxWifiKeyLen = 63
)

const (
	tunnelPasswordTagLen  = 1
	tunnelPasswordSaltLen = 2
)

// WifiKeyFormat names the attributes a device Wi-Fi key must arrive in
type WifiKeyFormat string

const (
	WifiKeyFormatAny            WifiKeyFormat = "any"
	WifiKeyFormatCiscoAVPair    WifiKeyFormat = "cisco-avpair"
	WifiKeyFormatTunnelPassword WifiKeyFormat = "tunnel-password"
	WifiKeyFormatBoth           WifiKeyFormat = "both"
)

func ParseWifiKeyFormat(v string) (WifiKeyFormat, error) {
	switch f := WifiKeyFormat(v); f {
	case WifiKeyFormatAny, WifiKeyFormatCiscoAVPair, WifiKeyFormatTunnelPassword, WifiKeyFormatBoth:
		return f, nil
	}
	return "", fmt.Errorf("invalid Wi-Fi key format: %s", v)
}

// ValidateWifiKey reports whether key can be used as a WPA passphrase. Errors
// do not hold the key.
func ValidateWifiKey(key string) error {
	if len(key) < minWifiKeyLen || len(key) > maxWifiKeyLen {
		return fmt.Errorf("key is %d bytes long, must be %d to %d", len(key), minWifiKeyLen, maxWifiKeyLen)
	}
	for i := range len(key) {
		if key[i] < ' ' || key[i] > '~' {
			return fmt.Errorf("key holds a character that is not printable ASCII at position %d", i+1)
		}
	}
	return nil
}

// VerifyWifiKey checks that the last Access-Accept carries the device Wi-Fi
// key expected in the attributes format asks for, and in no others. Errors
// name the attributes at fault but do not hold the key received.
func (s *AuthenticationSession) VerifyWifiKey(expected string, format WifiKeyFormat) error {
	err := s.checkWifiKeyDatagram()
	if err != nil {
		return err
	}
	avpairKey, inAVPair, err := ciscoWifiKey(s.lastReadDatagram.Attributes)
	if err != nil {
		return fmt.Errorf("wifi key: %w", err)
	}
	tunnelKey, inTunnelPassword, err := s.tunnelPasswordWifiKey()
	if err != nil {
		return fmt.Errorf("wifi key: %w", err)
	}

	if !inAVPair && !inTunnelPassword {
		return fmt.Errorf("wifi key: expected a key but none was received")
	}
	if inAVPair && inTunnelPassword && avpairKey != tunnelKey {
		return fmt.Errorf("wifi key: Cisco-AVPair and Tunnel-Password hold different keys")
	}
	received, receivedFormat := avpairKey, WifiKeyFormatCiscoAVPair
	if inTunnelPassword {
		received, receivedFormat = tunnelKey, WifiKeyFormatTunnelPassword
		if inAVPair {
			receivedFormat = WifiKeyFormatBoth
		}
	}
	if format != WifiKeyFormatAny && format != receivedFormat {
		return fmt.Errorf("wifi key: expected format %s but received %s", format, receivedFormat)
	}
	if received != expected {
		return fmt.Errorf("wifi key: key received is not the one expected")
	}
	return nil
}

// VerifyNoWifiKey checks that the last Access-Accept carries no device Wi-Fi
// key, not even one that could not be used.
func (s *AuthenticationSession) VerifyNoWifiKey() error {
	err := s.checkWifiKeyDatagram()
	if err != nil {
		return err
	}
	psks, modes, err := ciscoPSKPairs(s.lastReadDatagram.Attributes)
	if err != nil {
		return fmt.Errorf("wifi key: %w", err)
	}
	if len(psks) > 0 || len(modes) > 0 {
		return fmt.Errorf("wifi key: expected no key but received one in Cisco-AVPair")
	}
	if s.lastReadDatagram.Attributes.ContainsType(AttributeTypeTunnelPassword) {
		return fmt.Errorf("wifi key: expected no key but received one in Tunnel-Password")
	}
	return nil
}

func (s *AuthenticationSession) checkWifiKeyDatagram() error {
	if s.lastReadDatagram == nil || s.lastReadDatagram.Header.Code != CodeAccessAccept {
		return fmt.Errorf("wifi key: last read datagram was not an Access-Accept")
	}
	for _, a := range s.lastReadDatagram.Attributes {
		// a length byte below 2 is read as a value that swallows the
		// attributes behind it, which could hide a key
		if len(a.Value) > maxAttributeLen {
			return fmt.Errorf("wifi key: malformed %s: invalid attribute length", a.String())
		}
	}
	return nil
}

// ciscoPSKPairs returns the values of every `psk` and `psk-mode` Cisco-AVPair
func ciscoPSKPairs(as Attributes) (psks, modes []string, err error) {
	for _, a := range as {
		if a.Type != AttributeTypeVendorSpecific {
			continue
		}
		if len(a.Value) < 4 {
			return nil, nil, fmt.Errorf("malformed Vendor-Specific: too short to hold a vendor ID")
		}
		if VendorId(binary.BigEndian.Uint32(a.Value[:4])) != VendorIdCisco {
			continue
		}
		rest := len(a.Value) - 4
		if rest == 0 {
			return nil, nil, fmt.Errorf("malformed Cisco Vendor-Specific: holds no vendor attribute")
		}
		for _, va := range a.vendorAttributes() {
			rest -= 2 + len(va.Value)
			if va.Type != VendorTypeCiscoAVPair {
				continue
			}
			name, value, _ := strings.Cut(string(va.Value), "=")
			switch name {
			case "psk":
				psks = append(psks, value)
			case "psk-mode":
				modes = append(modes, value)
			}
		}
		if rest != 0 {
			return nil, nil, fmt.Errorf("malformed Cisco Vendor-Specific: vendor length does not fit the attribute")
		}
	}
	return psks, modes, nil
}

func ciscoWifiKey(as Attributes) (key string, found bool, err error) {
	psks, modes, err := ciscoPSKPairs(as)
	if err != nil {
		return "", false, err
	}
	if len(psks) == 0 && len(modes) == 0 {
		return "", false, nil
	}
	if len(psks) != 1 || len(modes) != 1 {
		return "", false, fmt.Errorf("malformed Cisco-AVPair: expected one psk and one psk-mode, received %d and %d", len(psks), len(modes))
	}
	if modes[0] != "ascii" {
		// the value is left out, as it is the key when the two are mixed up
		return "", false, fmt.Errorf("malformed Cisco-AVPair: psk-mode must be ascii")
	}
	err = ValidateWifiKey(psks[0])
	if err != nil {
		return "", false, fmt.Errorf("malformed Cisco-AVPair: psk: %w", err)
	}
	return psks[0], true, nil
}

// tunnelPasswordWifiKey reads the key out of Tunnel-Password. RFC 2868 allows
// several, each for a different tunnel, but a device has a single key.
func (s *AuthenticationSession) tunnelPasswordWifiKey() (key string, found bool, err error) {
	salts := make(map[string]struct{})
	for _, a := range s.lastReadDatagram.Attributes {
		if a.Type != AttributeTypeTunnelPassword {
			continue
		}
		pw, err := decryptTunnelPassword(a.Value, s.sharedSecret, s.lastWrittenDatagram.Header.Authenticator[:])
		if err != nil {
			return "", false, fmt.Errorf("malformed Tunnel-Password: %w", err)
		}
		err = ValidateWifiKey(string(pw))
		if err != nil {
			return "", false, fmt.Errorf("malformed Tunnel-Password: %w after decryption, it may be encrypted with another secret", err)
		}
		salt := string(a.Value[tunnelPasswordTagLen : tunnelPasswordTagLen+tunnelPasswordSaltLen])
		if _, ok := salts[salt]; ok {
			return "", false, fmt.Errorf("malformed Tunnel-Password: salt is used more than once")
		}
		salts[salt] = struct{}{}
		if found && string(pw) != key {
			return "", false, fmt.Errorf("several Tunnel-Password attributes hold different keys")
		}
		key, found = string(pw), true
	}
	return key, found, nil
}

// decryptTunnelPassword decrypts the value of a Tunnel-Password attribute. The
// tag is always there, zero when unused, and only tells tunnels apart.
func decryptTunnelPassword(v []byte, secret string, reqauth []byte) ([]byte, error) {
	encLen := len(v) - tunnelPasswordTagLen - tunnelPasswordSaltLen
	if encLen < md5.Size || encLen%md5.Size != 0 {
		return nil, fmt.Errorf("value of %d bytes is not a tag, a two byte salt and a multiple of %d encrypted bytes", len(v), md5.Size)
	}
	salt := v[tunnelPasswordTagLen : tunnelPasswordTagLen+tunnelPasswordSaltLen]
	if salt[0]&0x80 == 0 {
		return nil, fmt.Errorf("most significant bit of the salt is not set")
	}
	enc := v[tunnelPasswordTagLen+tunnelPasswordSaltLen:]

	dec := make([]byte, 0, len(enc))
	h := md5.New()
	prev := bytes.Join([][]byte{reqauth, salt}, nil)
	for i := 0; i < len(enc); i += md5.Size {
		block := enc[i : i+md5.Size]
		h.Reset()
		h.Write([]byte(secret))
		h.Write(prev)
		dec = h.Sum(dec)
		subtle.XORBytes(dec[i:], dec[i:], block)
		prev = block
	}

	pwLen := int(dec[0])
	padding := len(dec) - 1 - pwLen
	if padding < 0 || padding >= md5.Size {
		return nil, fmt.Errorf("password length of %d does not fit the %d bytes decrypted, it may be encrypted with another secret", pwLen, len(dec))
	}
	return dec[1 : 1+pwLen], nil
}
