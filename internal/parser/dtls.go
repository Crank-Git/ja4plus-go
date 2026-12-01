package parser

import "errors"

// Sizes of the two DTLS headers, from RFC 6347 sections 4.1 and 4.2.2.
const (
	// dtlsRecordHeaderLength holds type(1), version(2), epoch(2), sequence_number(6) and
	// length(2).
	dtlsRecordHeaderLength = 13
	// dtlsHandshakeHeaderLength holds msg_type(1), length(3), message_seq(2),
	// fragment_offset(3) and fragment_length(3). TLS keeps the first four bytes alone.
	dtlsHandshakeHeaderLength = 12
)

// isDTLSRecordVersion reports whether the version field names a DTLS version of the
// version map: 1.0, 1.2 or 1.3. `wireshark/source/packet-ja4.c:78` holds the same map.
func isDTLSRecordVersion(version uint16) bool {
	return version == 0xfeff || version == 0xfefd || version == 0xfefc
}

// dtlsHandshakeMessage returns the record version and the body of the first complete
// handshake message of the wanted type in a UDP payload.
//
// It returns a nil body and no error when the payload holds no such message, when the payload
// is not DTLS, and when the message is a fragment. The library keeps no fragment table for
// DTLS, so a fragmented hello yields no value.
//
// Every payload is untrusted input. Each length field is checked against the bytes that
// remain before the read, and the walk advances by at least 13 bytes for each record.
func dtlsHandshakeMessage(payload []byte, wanted byte) (uint16, []byte, error) {
	for pos := 0; pos+dtlsRecordHeaderLength <= len(payload); {
		recordType := payload[pos]
		version := uint16(payload[pos+1])<<8 | uint16(payload[pos+2])

		if !isDTLSRecordVersion(version) {
			return 0, nil, nil
		}

		length := int(payload[pos+11])<<8 | int(payload[pos+12])
		start := pos + dtlsRecordHeaderLength
		end := start + length

		if end > len(payload) {
			if recordType == TLSRecordTypeHandshake {
				return 0, nil, errors.New("DTLS record truncated")
			}

			return 0, nil, nil
		}

		if recordType == TLSRecordTypeHandshake {
			body, err := dtlsMessageInRecord(payload[start:end], wanted)
			if err != nil || body != nil {
				return version, body, err
			}
		}

		pos = end
	}

	return 0, nil, nil
}

// dtlsMessageInRecord reads the handshake messages that one record holds. A DTLS
// ServerHello shares a record with the messages that follow it.
func dtlsMessageInRecord(record []byte, wanted byte) ([]byte, error) {
	for len(record) >= dtlsHandshakeHeaderLength {
		length := int(record[1])<<16 | int(record[2])<<8 | int(record[3])
		fragmentOffset := int(record[6])<<16 | int(record[7])<<8 | int(record[8])
		fragmentLength := int(record[9])<<16 | int(record[10])<<8 | int(record[11])

		if fragmentLength > len(record)-dtlsHandshakeHeaderLength {
			if record[0] == wanted {
				return nil, errors.New("DTLS handshake message truncated")
			}

			return nil, nil
		}

		if record[0] == wanted {
			if fragmentOffset != 0 || fragmentLength != length {
				return nil, nil
			}

			return record[dtlsHandshakeHeaderLength : dtlsHandshakeHeaderLength+fragmentLength], nil
		}

		record = record[dtlsHandshakeHeaderLength+fragmentLength:]
	}

	return nil, nil
}

// tlsRecordOf wraps a handshake message body in a TLS record and a TLS handshake header.
// The TLS readers then parse a DTLS message without a second copy of their field logic.
// The body is at most 65523 bytes, because a DTLS record length is 16 bits wide, so the
// wrapped length fits the 16-bit field of the TLS record.
func tlsRecordOf(version uint16, handshakeType byte, body []byte) []byte {
	handshakeLength := len(body) + 4

	record := make([]byte, 0, 5+handshakeLength)
	record = append(record, TLSRecordTypeHandshake, byte(version>>8), byte(version),
		byte(handshakeLength>>8), byte(handshakeLength))
	record = append(record, handshakeType, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))

	return append(record, body...)
}

// ParseDTLSClientHello parses a DTLS ClientHello from a UDP payload.
// It returns nil, nil when the payload holds no complete DTLS ClientHello.
// It returns nil, error when the payload holds one that a length field cuts short.
//
// The reader strips the DTLS fields that TLS lacks, which are message_seq, the fragment
// fields and the cookie, and then it hands the body to ParseClientHello.
// `Version` holds the record version, and never the version of the hello.
// `wireshark/source/packet-ja4.c:1014` reads `dtls.record.version`, so the reading follows
// the dissector. #897 holds the ruling.
func ParseDTLSClientHello(payload []byte) (*ClientHello, error) {
	version, body, err := dtlsHandshakeMessage(payload, TLSHandshakeClientHello)
	if body == nil {
		return nil, err
	}

	// The cookie follows the session identifier: version(2), random(32), session_id.
	const sessionIDOffset = 2 + tlsRandomLength
	if len(body) < sessionIDOffset+1 {
		return nil, errors.New("ClientHello truncated: too short for version")
	}

	cookieOffset := sessionIDOffset + 1 + int(body[sessionIDOffset])
	if cookieOffset+1 > len(body) {
		return nil, errors.New("ClientHello truncated: no cookie length")
	}

	cookieEnd := cookieOffset + 1 + int(body[cookieOffset])
	if cookieEnd > len(body) {
		return nil, errors.New("ClientHello truncated: cookie passes the message")
	}

	stripped := make([]byte, 0, len(body))
	stripped = append(stripped, body[:cookieOffset]...)
	stripped = append(stripped, body[cookieEnd:]...)

	hello, err := ParseClientHello(tlsRecordOf(version, TLSHandshakeClientHello, stripped))
	if hello == nil {
		return nil, err
	}

	hello.Version = version
	hello.IsDTLS = true

	return hello, err
}

// ParseDTLSServerHello parses a DTLS ServerHello from a UDP payload.
// It returns nil, nil when the payload holds no complete DTLS ServerHello.
//
// `Version` holds the larger of the record version and each non-GREASE value of the
// supported_versions extension, compared as numbers. `wireshark/source/packet-ja4.c:1014`
// and `wireshark/source/packet-ja4.c:1042` read the two fields in that way.
func ParseDTLSServerHello(payload []byte) (*ServerHello, error) {
	version, body, err := dtlsHandshakeMessage(payload, TLSHandshakeServerHello)
	if body == nil {
		return nil, err
	}

	hello, err := ParseServerHello(tlsRecordOf(version, TLSHandshakeServerHello, body))
	if hello == nil {
		return nil, err
	}

	hello.IsDTLS = true
	hello.Version = version

	for _, supported := range hello.SupportedVersions {
		if !IsGreaseValue(supported) && supported > hello.Version {
			hello.Version = supported
		}
	}

	return hello, err
}
