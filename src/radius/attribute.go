/*
Copyright © 2024 Keytos alan@keytos.io

Define RADIUS attributes of the following format

	 0                   1                   2
	 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0
	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-
	|     Type      |    Length     |  Value ...
	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-
*/
package radius

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
)

const (
	maxAttributeLen = 255 - 2
)

// AttributeKey identifies an attribute to serialize. All vendor specific
// attributes share a single attribute type, so the vendor ID and vendor type
// are what tell them apart. Both are zero for every other attribute.
//
// TunnelTag is an RFC 2868 tag, written on the attribute name as in
// Tunnel-Private-Group-ID#1. HasTunnelTag distinguishes an explicit tag,
// including zero, from a tag that was left off. Tunnel-Type and
// Tunnel-Medium-Type store a tag of zero as left off, because both forms
// encode with a zero tag octet.
type AttributeKey struct {
	Type         AttributeType
	VendorId     VendorId
	VendorType   VendorType
	TunnelTag    byte
	HasTunnelTag bool
}

type AttributeMap map[AttributeKey][]string

// ContainsType reports whether the map holds a non vendor specific attribute
// of type t.
func (m AttributeMap) ContainsType(t AttributeType) bool {
	_, ok := m[AttributeKey{Type: t}]
	return ok
}

// SetType sets the values of a non vendor specific attribute of type t,
// replacing the values already held for it.
func (m AttributeMap) SetType(t AttributeType, vs ...string) {
	m[AttributeKey{Type: t}] = vs
}

type Attribute struct {
	Type  AttributeType
	Value []byte
}

func newAttribute(t AttributeType, v []byte) *Attribute {
	if len(v) > maxAttributeLen {
		panic("length of value of attribute too big")
	}
	return &Attribute{Type: t, Value: v}
}

func newEmptyAttribute(t AttributeType, l int) *Attribute {
	if l > maxAttributeLen {
		panic("length of empty attribute too big")
	}
	return newAttribute(t, make([]byte, l))
}

func newUserPasswordAttribute(password, secret string, authenticator []byte) *Attribute {
	s := []byte(secret)
	pw := []byte(password)
	enc := make([]byte, 0, ((len(pw)-1)|(15))+1)

	h := md5.New()
	h.Write(s)
	h.Write(authenticator)
	enc = h.Sum(enc)

	for i := 0; i < 16 && i < len(pw); i++ {
		enc[i] ^= pw[i]
	}

	for i := 16; i < len(pw); i += 16 {
		h.Reset()
		h.Write(s)
		h.Write(enc[i-16 : i])
		enc = h.Sum(enc)
		for j := 0; j < 16 && i+j < len(pw); j++ {
			enc[i+j] ^= pw[i+j]
		}
	}

	return newAttribute(AttributeTypeUserPassword, enc)
}

func newEmptyMessageAuthenticator() *Attribute {
	return newEmptyAttribute(AttributeTypeMessageAuthenticator, md5.Size)
}

func writeMessageAuthenticator(d *Datagram, ma *Attribute, secret string) error {
	if ma.Type != AttributeTypeMessageAuthenticator || len(ma.Value) != md5.Size {
		return fmt.Errorf("invalid message authenticator attribute")
	}
	for i := range ma.Value {
		ma.Value[i] = 0
	}
	mac := hmac.New(md5.New, []byte(secret))
	_, err := d.WriteTo(mac)
	if err != nil {
		return err
	}
	sum := mac.Sum(nil)
	copy(ma.Value, sum)
	return nil
}

func serializeAttributeMap(attrMap AttributeMap) ([]*Attribute, error) {
	attrs := make([]*Attribute, 0, len(attrMap))
	for k, vs := range attrMap {
		t := k.Type
		for _, v := range vs {
			switch t {
			case AttributeTypeUserName,
				AttributeTypeFilterId,
				AttributeTypeReplyMessage,
				AttributeTypeCallbackNumber,
				AttributeTypeCallbackId,
				AttributeTypeFramedRoute,
				AttributeTypeCalledStationId,
				AttributeTypeCallingStationId,
				AttributeTypeNasIdentifier,
				AttributeTypeLoginLatService,
				AttributeTypeLoginLatNode,
				AttributeTypeAcctSessionId,
				AttributeTypeAcctMultiSessionId,
				AttributeTypeLoginLatPort,
				AttributeTypeClass:
				attrs = append(attrs, newAttribute(t, []byte(v)))
			case AttributeTypeState,
				AttributeTypeProxyState,
				AttributeTypeEapMessage,
				AttributeTypeLoginLatGroup,
				AttributeTypeFramedAppleTalkZone,
				AttributeTypeUserPriorityTable:
				a := newEmptyAttribute(t, len(v)/2)
				_, err := hex.Decode(a.Value, []byte(v))
				if err != nil {
					return attrs, fmt.Errorf("invalid hex string: %w", err)
				}
				attrs = append(attrs, a)
			case AttributeTypeMessageAuthenticator:
				attrs = append(attrs, newEmptyMessageAuthenticator())
			case AttributeTypeNasIpAddress,
				AttributeTypeFramedIpAddress,
				AttributeTypeFramedIpNetmask,
				AttributeTypeLoginIpHost:
				ip := net.ParseIP(v)
				ip = ip.To4()
				if ip == nil {
					return attrs, fmt.Errorf("invalid IPv4 address: %s", v)
				}
				attrs = append(attrs, newAttribute(t, ip))
			case AttributeTypeNasPort,
				AttributeTypeFramedMtu,
				AttributeTypeLoginTcpPort,
				AttributeTypeFramedIpxNetwork,
				AttributeTypeSessionTimeout,
				AttributeTypeIdleTimeout,
				AttributeTypeFramedAppleTalkLink,
				AttributeTypeFramedAppleTalkNetwork,
				AttributeTypeAcctDelayTime,
				AttributeTypeAcctInputOctets,
				AttributeTypeAcctOutputOctets,
				AttributeTypeAcctSessionTime,
				AttributeTypeAcctInputPackets,
				AttributeTypeAcctOutputPackets,
				AttributeTypeAcctLinkCount,
				AttributeTypePortLimit:
				i, err := strconv.ParseUint(v, 10, 0)
				if err != nil {
					return attrs, err
				}
				a := newEmptyAttribute(t, 4)
				binary.BigEndian.PutUint32(a.Value, uint32(i))
				attrs = append(attrs, a)
			case AttributeTypeServiceType,
				AttributeTypeFramedProtocol,
				AttributeTypeFramedRouting,
				AttributeTypeFramedCompression,
				AttributeTypeLoginService,
				AttributeTypeTerminationAction,
				AttributeTypeErrorCause,
				AttributeTypeAcctStatusType,
				AttributeTypeAcctAuthentic,
				AttributeTypeAcctTerminateCause,
				AttributeTypeNasPortType,
				AttributeTypeIngressFilters:
				a := newEmptyAttribute(t, 4)
				err := ParseAttributeEnumData(a.Value, t, v)
				if err != nil {
					return attrs, err
				}
				attrs = append(attrs, a)
			case AttributeTypeVendorSpecific:
				a, err := serializeVendorSpecificAttribute(k.VendorId, k.VendorType, v)
				if err != nil {
					return attrs, err
				}
				attrs = append(attrs, a)
			case AttributeTypeTunnelType, AttributeTypeTunnelMediumType:
				a, err := serializeTunnelEnumAttribute(k, v)
				if err != nil {
					return attrs, err
				}
				attrs = append(attrs, a)
			case AttributeTypeTunnelPrivateGroupId:
				a, err := serializeTunnelPrivateGroupId(k, v)
				if err != nil {
					return attrs, err
				}
				attrs = append(attrs, a)
			case AttributeTypeEgressVlanId:
				a, err := serializeEgressVlanId(v)
				if err != nil {
					return attrs, err
				}
				attrs = append(attrs, a)
			case AttributeTypeEgressVlanName:
				a, err := serializeEgressVlanName(v)
				if err != nil {
					return attrs, err
				}
				attrs = append(attrs, a)
			case AttributeTypeUserPassword,
				AttributeTypeTunnelPassword:
				return attrs, fmt.Errorf("use other constructors for encrypted attributes")
			default:
				return attrs, fmt.Errorf("unimplemented attribute: %s", t.String())
			}
		}
	}
	return attrs, nil
}

type Attributes []*Attribute

func (as Attributes) FirstOfType(t AttributeType) *Attribute {
	for _, a := range as {
		if a.Type == t {
			return a
		}
	}
	return nil
}

func (as *Attributes) ContainsType(t AttributeType) bool {
	return as.FirstOfType(t) != nil
}

// String names the attribute. Vendor specific attributes are named after the
// vendor attribute they hold rather than after their shared attribute type.
func (a *Attribute) String() string {
	if a.Type == AttributeTypeVendorSpecific {
		return a.vendorSpecificString()
	}
	return a.Type.String()
}

// matches reports whether a carries the attribute expected. A vendor specific
// attribute is matched on the vendor attributes it holds rather than on its
// whole value, since a server may pack several vendor attributes into a single
// attribute of type Vendor-Specific.
func (a *Attribute) matches(expected *Attribute) bool {
	if a.Type != expected.Type {
		return false
	}
	if a.Type != AttributeTypeVendorSpecific {
		return subtle.ConstantTimeCompare(a.Value, expected.Value) == 1
	}
	evas := expected.vendorAttributes()
	if len(evas) == 0 {
		return false
	}
	for _, eva := range evas {
		if !a.holdsVendorAttribute(eva) {
			return false
		}
	}
	return true
}

type AttributeType uint8

const (
	AttributeTypeUserName               AttributeType = 1
	AttributeTypeUserPassword           AttributeType = 2
	AttributeTypeChapPassword           AttributeType = 3
	AttributeTypeNasIpAddress           AttributeType = 4
	AttributeTypeNasPort                AttributeType = 5
	AttributeTypeServiceType            AttributeType = 6
	AttributeTypeFramedProtocol         AttributeType = 7
	AttributeTypeFramedIpAddress        AttributeType = 8
	AttributeTypeFramedIpNetmask        AttributeType = 9
	AttributeTypeFramedRouting          AttributeType = 10
	AttributeTypeFilterId               AttributeType = 11
	AttributeTypeFramedMtu              AttributeType = 12
	AttributeTypeFramedCompression      AttributeType = 13
	AttributeTypeLoginIpHost            AttributeType = 14
	AttributeTypeLoginService           AttributeType = 15
	AttributeTypeLoginTcpPort           AttributeType = 16
	AttributeTypeReplyMessage           AttributeType = 18
	AttributeTypeCallbackNumber         AttributeType = 19
	AttributeTypeCallbackId             AttributeType = 20
	AttributeTypeFramedRoute            AttributeType = 22
	AttributeTypeFramedIpxNetwork       AttributeType = 23
	AttributeTypeState                  AttributeType = 24
	AttributeTypeClass                  AttributeType = 25
	AttributeTypeVendorSpecific         AttributeType = 26
	AttributeTypeSessionTimeout         AttributeType = 27
	AttributeTypeIdleTimeout            AttributeType = 28
	AttributeTypeTerminationAction      AttributeType = 29
	AttributeTypeCalledStationId        AttributeType = 30
	AttributeTypeCallingStationId       AttributeType = 31
	AttributeTypeNasIdentifier          AttributeType = 32
	AttributeTypeProxyState             AttributeType = 33
	AttributeTypeLoginLatService        AttributeType = 34
	AttributeTypeLoginLatNode           AttributeType = 35
	AttributeTypeLoginLatGroup          AttributeType = 36
	AttributeTypeFramedAppleTalkLink    AttributeType = 37
	AttributeTypeFramedAppleTalkNetwork AttributeType = 38
	AttributeTypeFramedAppleTalkZone    AttributeType = 39
	AttributeTypeErrorCause             AttributeType = 101

	// Accounting Attributes
	AttributeTypeAcctStatusType     AttributeType = 40
	AttributeTypeAcctDelayTime      AttributeType = 41
	AttributeTypeAcctInputOctets    AttributeType = 42
	AttributeTypeAcctOutputOctets   AttributeType = 43
	AttributeTypeAcctSessionId      AttributeType = 44
	AttributeTypeAcctAuthentic      AttributeType = 45
	AttributeTypeAcctSessionTime    AttributeType = 46
	AttributeTypeAcctInputPackets   AttributeType = 47
	AttributeTypeAcctOutputPackets  AttributeType = 48
	AttributeTypeAcctTerminateCause AttributeType = 49
	AttributeTypeAcctMultiSessionId AttributeType = 50
	AttributeTypeAcctLinkCount      AttributeType = 51

	AttributeTypeChapChallenge AttributeType = 60
	AttributeTypeNasPortType   AttributeType = 61
	AttributeTypePortLimit     AttributeType = 62
	AttributeTypeLoginLatPort  AttributeType = 63

	// Tunnel for Cisco
	AttributeTypeTunnelType           AttributeType = 64
	AttributeTypeTunnelMediumType     AttributeType = 65
	AttributeTypeTunnelPassword       AttributeType = 69
	AttributeTypeTunnelPrivateGroupId AttributeType = 81

	// VLAN Attributes
	AttributeTypeEgressVlanId      AttributeType = 56
	AttributeTypeIngressFilters    AttributeType = 57
	AttributeTypeEgressVlanName    AttributeType = 58
	AttributeTypeUserPriorityTable AttributeType = 59

	// RADIUS/EAP attributes
	AttributeTypeEapMessage           AttributeType = 79
	AttributeTypeMessageAuthenticator AttributeType = 80
)

type AttributeTypeLabel string

const (
	AttributeTypeLabelUserName               AttributeTypeLabel = "User-Name"
	AttributeTypeLabelUserPassword           AttributeTypeLabel = "User-Password"
	AttributeTypeLabelChapPassword           AttributeTypeLabel = "CHAP-Password"
	AttributeTypeLabelNasIpAddress           AttributeTypeLabel = "NAS-IP-Address"
	AttributeTypeLabelNasPort                AttributeTypeLabel = "NAS-Port"
	AttributeTypeLabelServiceType            AttributeTypeLabel = "Service-Type"
	AttributeTypeLabelFramedProtocol         AttributeTypeLabel = "Framed-Protocol"
	AttributeTypeLabelFramedIpAddress        AttributeTypeLabel = "Framed-IP-Address"
	AttributeTypeLabelFramedIpNetmask        AttributeTypeLabel = "Framed-IP-Netmask"
	AttributeTypeLabelFramedRouting          AttributeTypeLabel = "Framed-Routing"
	AttributeTypeLabelFilterId               AttributeTypeLabel = "Filter-Id"
	AttributeTypeLabelFramedMtu              AttributeTypeLabel = "Framed-MTU"
	AttributeTypeLabelFramedCompression      AttributeTypeLabel = "Framed-Compression"
	AttributeTypeLabelLoginIpHost            AttributeTypeLabel = "Login-IP-Host"
	AttributeTypeLabelLoginService           AttributeTypeLabel = "Login-Service"
	AttributeTypeLabelLoginTcpPort           AttributeTypeLabel = "Login-TCP-Port"
	AttributeTypeLabelReplyMessage           AttributeTypeLabel = "Reply-Message"
	AttributeTypeLabelCallbackNumber         AttributeTypeLabel = "Callback-Number"
	AttributeTypeLabelCallbackId             AttributeTypeLabel = "Callback-Id"
	AttributeTypeLabelFramedRoute            AttributeTypeLabel = "Framed-Route"
	AttributeTypeLabelFramedIpxNetwork       AttributeTypeLabel = "Framed-IPX-Network"
	AttributeTypeLabelState                  AttributeTypeLabel = "State"
	AttributeTypeLabelClass                  AttributeTypeLabel = "Class"
	AttributeTypeLabelVendorSpecific         AttributeTypeLabel = "Vendor-Specific"
	AttributeTypeLabelSessionTimeout         AttributeTypeLabel = "Session-Timeout"
	AttributeTypeLabelIdleTimeout            AttributeTypeLabel = "Idle-Timeout"
	AttributeTypeLabelTerminationAction      AttributeTypeLabel = "Termination-Action"
	AttributeTypeLabelCalledStationId        AttributeTypeLabel = "Called-Station-Id"
	AttributeTypeLabelCallingStationId       AttributeTypeLabel = "Calling-Station-Id"
	AttributeTypeLabelNasIdentifier          AttributeTypeLabel = "NAS-Identifier"
	AttributeTypeLabelProxyState             AttributeTypeLabel = "Proxy-State"
	AttributeTypeLabelLoginLatService        AttributeTypeLabel = "Login-LAT-Service"
	AttributeTypeLabelLoginLatNode           AttributeTypeLabel = "Login-LAT-Node"
	AttributeTypeLabelLoginLatGroup          AttributeTypeLabel = "Login-LAT-Group"
	AttributeTypeLabelFramedAppleTalkLink    AttributeTypeLabel = "Framed-AppleTalk-Link"
	AttributeTypeLabelFramedAppleTalkNetwork AttributeTypeLabel = "Framed-AppleTalk-Network"
	AttributeTypeLabelFramedAppleTalkZone    AttributeTypeLabel = "Framed-AppleTalk-Zone"
	AttributeTypeLabelErrorCause             AttributeTypeLabel = "Error-Cause"

	AttributeTypeLabelAcctStatusType     AttributeTypeLabel = "Acct-Status-Type"
	AttributeTypeLabelAcctDelayTime      AttributeTypeLabel = "Acct-Delay-Time"
	AttributeTypeLabelAcctInputOctets    AttributeTypeLabel = "Acct-Input-Octets"
	AttributeTypeLabelAcctOutputOctets   AttributeTypeLabel = "Acct-Output-Octets"
	AttributeTypeLabelAcctSessionId      AttributeTypeLabel = "Acct-Session-Id"
	AttributeTypeLabelAcctAuthentic      AttributeTypeLabel = "Acct-Authentic"
	AttributeTypeLabelAcctSessionTime    AttributeTypeLabel = "Acct-Session-Time"
	AttributeTypeLabelAcctInputPackets   AttributeTypeLabel = "Acct-Input-Packets"
	AttributeTypeLabelAcctOutputPackets  AttributeTypeLabel = "Acct-Output-Packets"
	AttributeTypeLabelAcctTerminateCause AttributeTypeLabel = "Acct-Terminate-Cause"
	AttributeTypeLabelAcctMultiSessionId AttributeTypeLabel = "Acct-Multi-Session-Id"
	AttributeTypeLabelAcctLinkCount      AttributeTypeLabel = "Acct-Link-Count"

	AttributeTypeLabelChapChallenge AttributeTypeLabel = "CHAP-Challenge"
	AttributeTypeLabelNasPortType   AttributeTypeLabel = "NAS-Port-Type"
	AttributeTypeLabelPortLimit     AttributeTypeLabel = "Port-Limit"
	AttributeTypeLabelLoginLatPort  AttributeTypeLabel = "Login-LAT-Port"

	AttributeTypeLabelTunnelType           AttributeTypeLabel = "Tunnel-Type"
	AttributeTypeLabelTunnelMediumType     AttributeTypeLabel = "Tunnel-Medium-Type"
	AttributeTypeLabelTunnelPassword       AttributeTypeLabel = "Tunnel-Password"
	AttributeTypeLabelTunnelPrivateGroupId AttributeTypeLabel = "Tunnel-Private-Group-ID"

	AttributeTypeLabelEgressVlanId      AttributeTypeLabel = "Egress-VLANID"
	AttributeTypeLabelIngressFilters    AttributeTypeLabel = "Ingress-Filters"
	AttributeTypeLabelEgressVlanName    AttributeTypeLabel = "Egress-VLAN-Name"
	AttributeTypeLabelUserPriorityTable AttributeTypeLabel = "User-Priority-Table"

	AttributeTypeLabelEapMessage           AttributeTypeLabel = "EAP-Message"
	AttributeTypeLabelMessageAuthenticator AttributeTypeLabel = "Message-Authenticator"
)

// AttributeKeyFromString resolves an attribute label to the key identifying
// the attribute. Vendor specific attributes are addressed either by the name
// of the vendor attribute, e.g. `Fortinet-Group-Name`, or generically as
// `Vendor-Specific:<vendor ID>:<vendor type>`. A tunnel attribute may carry
// an RFC 2868 tag as a # suffix, e.g. `Tunnel-Private-Group-ID#1`.
func AttributeKeyFromString(label string) (AttributeKey, error) {
	name, tagText, hasTag := strings.Cut(label, "#")
	k, err := attributeKeyFromName(name)
	if err != nil {
		return AttributeKey{}, err
	}
	if !hasTag {
		return k, nil
	}
	if k.Type != AttributeTypeTunnelType &&
		k.Type != AttributeTypeTunnelMediumType &&
		k.Type != AttributeTypeTunnelPrivateGroupId {
		return AttributeKey{}, fmt.Errorf("%s does not take a tunnel tag", name)
	}
	n, err := strconv.ParseUint(tagText, 10, 8)
	if err != nil || n > maxTunnelTag {
		return AttributeKey{}, fmt.Errorf("invalid tunnel tag %q", tagText)
	}
	// A zero tag on a tunnel enum is the same encoding as leaving the tag off.
	if n == 0 && k.Type != AttributeTypeTunnelPrivateGroupId {
		return k, nil
	}
	k.TunnelTag = byte(n)
	k.HasTunnelTag = true
	return k, nil
}

func attributeKeyFromName(name string) (AttributeKey, error) {
	if k, ok := vendorAttributeKeyFromLabel(name); ok {
		return k, nil
	}
	if strings.HasPrefix(name, string(AttributeTypeLabelVendorSpecific)+":") {
		return vendorAttributeKeyFromGenericLabel(name)
	}
	t, err := AttributeTypeFromString(name)
	if err != nil {
		return AttributeKey{}, err
	}
	if t == AttributeTypeVendorSpecific {
		return AttributeKey{}, fmt.Errorf("vendor specific attribute must be addressed by vendor attribute name or as %s:<vendor ID>:<vendor type>", AttributeTypeLabelVendorSpecific)
	}
	return AttributeKey{Type: t}, nil
}

func AttributeTypeFromString(label string) (AttributeType, error) {
	switch AttributeTypeLabel(label) {
	case AttributeTypeLabelUserName:
		return AttributeTypeUserName, nil
	case AttributeTypeLabelUserPassword:
		return AttributeTypeUserPassword, nil
	case AttributeTypeLabelChapPassword:
		return AttributeTypeChapPassword, nil
	case AttributeTypeLabelNasIpAddress:
		return AttributeTypeNasIpAddress, nil
	case AttributeTypeLabelNasPort:
		return AttributeTypeNasPort, nil
	case AttributeTypeLabelServiceType:
		return AttributeTypeServiceType, nil
	case AttributeTypeLabelFramedProtocol:
		return AttributeTypeFramedProtocol, nil
	case AttributeTypeLabelFramedIpAddress:
		return AttributeTypeFramedIpAddress, nil
	case AttributeTypeLabelFramedIpNetmask:
		return AttributeTypeFramedIpNetmask, nil
	case AttributeTypeLabelFramedRouting:
		return AttributeTypeFramedRouting, nil
	case AttributeTypeLabelFilterId:
		return AttributeTypeFilterId, nil
	case AttributeTypeLabelFramedMtu:
		return AttributeTypeFramedMtu, nil
	case AttributeTypeLabelFramedCompression:
		return AttributeTypeFramedCompression, nil
	case AttributeTypeLabelLoginIpHost:
		return AttributeTypeLoginIpHost, nil
	case AttributeTypeLabelLoginService:
		return AttributeTypeLoginService, nil
	case AttributeTypeLabelLoginTcpPort:
		return AttributeTypeLoginTcpPort, nil
	case AttributeTypeLabelReplyMessage:
		return AttributeTypeReplyMessage, nil
	case AttributeTypeLabelCallbackNumber:
		return AttributeTypeCallbackNumber, nil
	case AttributeTypeLabelCallbackId:
		return AttributeTypeCallbackId, nil
	case AttributeTypeLabelFramedRoute:
		return AttributeTypeFramedRoute, nil
	case AttributeTypeLabelFramedIpxNetwork:
		return AttributeTypeFramedIpxNetwork, nil
	case AttributeTypeLabelState:
		return AttributeTypeState, nil
	case AttributeTypeLabelClass:
		return AttributeTypeClass, nil
	case AttributeTypeLabelVendorSpecific:
		return AttributeTypeVendorSpecific, nil
	case AttributeTypeLabelSessionTimeout:
		return AttributeTypeSessionTimeout, nil
	case AttributeTypeLabelIdleTimeout:
		return AttributeTypeIdleTimeout, nil
	case AttributeTypeLabelTerminationAction:
		return AttributeTypeTerminationAction, nil
	case AttributeTypeLabelCalledStationId:
		return AttributeTypeCalledStationId, nil
	case AttributeTypeLabelCallingStationId:
		return AttributeTypeCallingStationId, nil
	case AttributeTypeLabelNasIdentifier:
		return AttributeTypeNasIdentifier, nil
	case AttributeTypeLabelProxyState:
		return AttributeTypeProxyState, nil
	case AttributeTypeLabelLoginLatService:
		return AttributeTypeLoginLatService, nil
	case AttributeTypeLabelLoginLatNode:
		return AttributeTypeLoginLatNode, nil
	case AttributeTypeLabelLoginLatGroup:
		return AttributeTypeLoginLatGroup, nil
	case AttributeTypeLabelFramedAppleTalkLink:
		return AttributeTypeFramedAppleTalkLink, nil
	case AttributeTypeLabelFramedAppleTalkNetwork:
		return AttributeTypeFramedAppleTalkNetwork, nil
	case AttributeTypeLabelFramedAppleTalkZone:
		return AttributeTypeFramedAppleTalkZone, nil
	case AttributeTypeLabelErrorCause:
		return AttributeTypeErrorCause, nil
	case AttributeTypeLabelAcctStatusType:
		return AttributeTypeAcctStatusType, nil
	case AttributeTypeLabelAcctDelayTime:
		return AttributeTypeAcctDelayTime, nil
	case AttributeTypeLabelAcctInputOctets:
		return AttributeTypeAcctInputOctets, nil
	case AttributeTypeLabelAcctOutputOctets:
		return AttributeTypeAcctOutputOctets, nil
	case AttributeTypeLabelAcctSessionId:
		return AttributeTypeAcctSessionId, nil
	case AttributeTypeLabelAcctAuthentic:
		return AttributeTypeAcctAuthentic, nil
	case AttributeTypeLabelAcctSessionTime:
		return AttributeTypeAcctSessionTime, nil
	case AttributeTypeLabelAcctInputPackets:
		return AttributeTypeAcctInputPackets, nil
	case AttributeTypeLabelAcctOutputPackets:
		return AttributeTypeAcctOutputPackets, nil
	case AttributeTypeLabelAcctTerminateCause:
		return AttributeTypeAcctTerminateCause, nil
	case AttributeTypeLabelAcctMultiSessionId:
		return AttributeTypeAcctMultiSessionId, nil
	case AttributeTypeLabelAcctLinkCount:
		return AttributeTypeAcctLinkCount, nil
	case AttributeTypeLabelChapChallenge:
		return AttributeTypeChapChallenge, nil
	case AttributeTypeLabelNasPortType:
		return AttributeTypeNasPortType, nil
	case AttributeTypeLabelPortLimit:
		return AttributeTypePortLimit, nil
	case AttributeTypeLabelLoginLatPort:
		return AttributeTypeLoginLatPort, nil
	case AttributeTypeLabelTunnelType:
		return AttributeTypeTunnelType, nil
	case AttributeTypeLabelTunnelMediumType:
		return AttributeTypeTunnelMediumType, nil
	case AttributeTypeLabelTunnelPassword:
		return AttributeTypeTunnelPassword, nil
	case AttributeTypeLabelTunnelPrivateGroupId:
		return AttributeTypeTunnelPrivateGroupId, nil
	case AttributeTypeLabelEgressVlanId:
		return AttributeTypeEgressVlanId, nil
	case AttributeTypeLabelIngressFilters:
		return AttributeTypeIngressFilters, nil
	case AttributeTypeLabelEgressVlanName:
		return AttributeTypeEgressVlanName, nil
	case AttributeTypeLabelUserPriorityTable:
		return AttributeTypeUserPriorityTable, nil
	case AttributeTypeLabelEapMessage:
		return AttributeTypeEapMessage, nil
	case AttributeTypeLabelMessageAuthenticator:
		return AttributeTypeMessageAuthenticator, nil
	}
	return 0, fmt.Errorf("unknown attribute type label: %s", label)
}

func (t AttributeType) String() string {
	switch t {
	case AttributeTypeUserName:
		return string(AttributeTypeLabelUserName)
	case AttributeTypeUserPassword:
		return string(AttributeTypeLabelUserPassword)
	case AttributeTypeChapPassword:
		return string(AttributeTypeLabelChapPassword)
	case AttributeTypeNasIpAddress:
		return string(AttributeTypeLabelNasIpAddress)
	case AttributeTypeNasPort:
		return string(AttributeTypeLabelNasPort)
	case AttributeTypeServiceType:
		return string(AttributeTypeLabelServiceType)
	case AttributeTypeFramedProtocol:
		return string(AttributeTypeLabelFramedProtocol)
	case AttributeTypeFramedIpAddress:
		return string(AttributeTypeLabelFramedIpAddress)
	case AttributeTypeFramedIpNetmask:
		return string(AttributeTypeLabelFramedIpNetmask)
	case AttributeTypeFramedRouting:
		return string(AttributeTypeLabelFramedRouting)
	case AttributeTypeFilterId:
		return string(AttributeTypeLabelFilterId)
	case AttributeTypeFramedMtu:
		return string(AttributeTypeLabelFramedMtu)
	case AttributeTypeFramedCompression:
		return string(AttributeTypeLabelFramedCompression)
	case AttributeTypeLoginIpHost:
		return string(AttributeTypeLabelLoginIpHost)
	case AttributeTypeLoginService:
		return string(AttributeTypeLabelLoginService)
	case AttributeTypeLoginTcpPort:
		return string(AttributeTypeLabelLoginTcpPort)
	case AttributeTypeReplyMessage:
		return string(AttributeTypeLabelReplyMessage)
	case AttributeTypeCallbackNumber:
		return string(AttributeTypeLabelCallbackNumber)
	case AttributeTypeCallbackId:
		return string(AttributeTypeLabelCallbackId)
	case AttributeTypeFramedRoute:
		return string(AttributeTypeLabelFramedRoute)
	case AttributeTypeFramedIpxNetwork:
		return string(AttributeTypeLabelFramedIpxNetwork)
	case AttributeTypeState:
		return string(AttributeTypeLabelState)
	case AttributeTypeClass:
		return string(AttributeTypeLabelClass)
	case AttributeTypeVendorSpecific:
		return string(AttributeTypeLabelVendorSpecific)
	case AttributeTypeSessionTimeout:
		return string(AttributeTypeLabelSessionTimeout)
	case AttributeTypeIdleTimeout:
		return string(AttributeTypeLabelIdleTimeout)
	case AttributeTypeTerminationAction:
		return string(AttributeTypeLabelTerminationAction)
	case AttributeTypeCalledStationId:
		return string(AttributeTypeLabelCalledStationId)
	case AttributeTypeCallingStationId:
		return string(AttributeTypeLabelCallingStationId)
	case AttributeTypeNasIdentifier:
		return string(AttributeTypeLabelNasIdentifier)
	case AttributeTypeProxyState:
		return string(AttributeTypeLabelProxyState)
	case AttributeTypeLoginLatService:
		return string(AttributeTypeLabelLoginLatService)
	case AttributeTypeLoginLatNode:
		return string(AttributeTypeLabelLoginLatNode)
	case AttributeTypeLoginLatGroup:
		return string(AttributeTypeLabelLoginLatGroup)
	case AttributeTypeFramedAppleTalkLink:
		return string(AttributeTypeLabelFramedAppleTalkLink)
	case AttributeTypeFramedAppleTalkNetwork:
		return string(AttributeTypeLabelFramedAppleTalkNetwork)
	case AttributeTypeFramedAppleTalkZone:
		return string(AttributeTypeLabelFramedAppleTalkZone)
	case AttributeTypeErrorCause:
		return string(AttributeTypeLabelErrorCause)
	case AttributeTypeAcctStatusType:
		return string(AttributeTypeLabelAcctStatusType)
	case AttributeTypeAcctDelayTime:
		return string(AttributeTypeLabelAcctDelayTime)
	case AttributeTypeAcctInputOctets:
		return string(AttributeTypeLabelAcctInputOctets)
	case AttributeTypeAcctOutputOctets:
		return string(AttributeTypeLabelAcctOutputOctets)
	case AttributeTypeAcctSessionId:
		return string(AttributeTypeLabelAcctSessionId)
	case AttributeTypeAcctAuthentic:
		return string(AttributeTypeLabelAcctAuthentic)
	case AttributeTypeAcctSessionTime:
		return string(AttributeTypeLabelAcctSessionTime)
	case AttributeTypeAcctInputPackets:
		return string(AttributeTypeLabelAcctInputPackets)
	case AttributeTypeAcctOutputPackets:
		return string(AttributeTypeLabelAcctOutputPackets)
	case AttributeTypeAcctTerminateCause:
		return string(AttributeTypeLabelAcctTerminateCause)
	case AttributeTypeAcctMultiSessionId:
		return string(AttributeTypeLabelAcctMultiSessionId)
	case AttributeTypeAcctLinkCount:
		return string(AttributeTypeLabelAcctLinkCount)
	case AttributeTypeChapChallenge:
		return string(AttributeTypeLabelChapChallenge)
	case AttributeTypeNasPortType:
		return string(AttributeTypeLabelNasPortType)
	case AttributeTypePortLimit:
		return string(AttributeTypeLabelPortLimit)
	case AttributeTypeLoginLatPort:
		return string(AttributeTypeLabelLoginLatPort)
	case AttributeTypeTunnelType:
		return string(AttributeTypeLabelTunnelType)
	case AttributeTypeTunnelMediumType:
		return string(AttributeTypeLabelTunnelMediumType)
	case AttributeTypeTunnelPassword:
		return string(AttributeTypeLabelTunnelPassword)
	case AttributeTypeTunnelPrivateGroupId:
		return string(AttributeTypeLabelTunnelPrivateGroupId)
	case AttributeTypeEgressVlanId:
		return string(AttributeTypeLabelEgressVlanId)
	case AttributeTypeIngressFilters:
		return string(AttributeTypeLabelIngressFilters)
	case AttributeTypeEgressVlanName:
		return string(AttributeTypeLabelEgressVlanName)
	case AttributeTypeUserPriorityTable:
		return string(AttributeTypeLabelUserPriorityTable)
	case AttributeTypeEapMessage:
		return string(AttributeTypeLabelEapMessage)
	case AttributeTypeMessageAuthenticator:
		return string(AttributeTypeLabelMessageAuthenticator)
	}
	return fmt.Sprintf("Unknown (%d)", t)
}
