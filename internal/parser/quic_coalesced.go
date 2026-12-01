package parser

// SplitQUICDatagram returns the packets that one UDP payload carries, in order.
//
// RFC 9000 Section 12.2 lets a sender coalesce several long header packets in one datagram,
// and a short header packet ends the datagram because it holds no length field. A server
// often sends an Initial packet and a Handshake packet in one datagram, so a reader that
// decrypts the first packet alone misses the second.
//
// Each element is a slice of the payload, and the function copies nothing. It stops at the
// first packet it cannot bound, and it returns the packets it read before that packet. It
// never panics.
func SplitQUICDatagram(payload []byte) [][]byte {
	var packets [][]byte

	for len(payload) > 0 {
		// A short header packet holds no length field, so it runs to the end of the datagram.
		if payload[0]&0x80 == 0 {
			return append(packets, payload)
		}

		_, end, _, err := quicProtectedRange(payload, 0)
		if err != nil {
			return packets
		}

		packets = append(packets, payload[:end])
		payload = payload[end:]
	}

	return packets
}
