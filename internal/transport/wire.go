package transport

import (
	"encoding/binary"

	"codeberg.org/miekg/dns"
)

// Wire is the message m holds, as it goes in a datagram. The codec keeps the
// two-octet length of a TCP stream in front of it in Data; a capture, a size
// and a datagram take the message alone.
func Wire(m *dns.Msg) []byte {
	if len(m.Data) < dns.MsgPrefixSize {
		return nil
	}
	return m.Data[dns.MsgPrefixSize:]
}

// framed is the message that holds wire, the way the codec expects to unpack
// it.
func framed(wire []byte) *dns.Msg {
	data := make([]byte, dns.MsgPrefixSize, dns.MsgPrefixSize+len(wire))
	binary.BigEndian.PutUint16(data, uint16(len(wire)))
	return &dns.Msg{Data: append(data, wire...)}
}
