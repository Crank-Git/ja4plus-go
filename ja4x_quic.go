package ja4plus

import (
	"fmt"

	"github.com/Crank-Git/ja4plus-go/internal/parser"
	"github.com/gopacket/gopacket"
)

// ja4xQUICConnection holds what the reader needs to open the Handshake packets of one QUIC
// connection.
type ja4xQUICConnection struct {
	// random is the Random field of the ClientHello, which names the connection in a key
	// log. A client Initial packet carries it, so the reader holds it from that packet on.
	random []byte
	// fragments holds the CRYPTO fragments that the server sent in Handshake packets. A
	// Certificate message is larger than one packet, so the message arrives in pieces.
	// `parser.CollectCryptoFragments` bounds the bytes they hold.
	fragments []parser.CryptoFragment
}

// processQUIC returns the certificates that one UDP datagram completes.
//
// QUIC holds no TLS record layer, and the server sends the Certificate message in CRYPTO
// frames of Handshake packets. RFC 9001 section 4.1.3 states that a CRYPTO frame carries the
// handshake messages without a record header. The Handshake packets are protected with the
// server handshake traffic secret, so this reader needs the key log, and it reads nothing
// without one. #889 built it, because the FoxIO dissector reads the certificate of
// `chrome-cloudflare-quic-with-secrets.pcapng` at frame 51 this way.
func (f *JA4XFingerprinter) processQUIC(packet gopacket.Packet) []FingerprintResult {
	if f.keyLog == nil {
		return nil
	}

	udp := parser.GetUDPLayer(packet)
	if udp == nil || !parser.HasQUICLongHeader(udp.Payload) {
		return nil
	}

	srcIP, dstIP, _, ok := parser.GetIPInfo(packet)
	if !ok {
		return nil
	}

	srcPort := uint16(udp.SrcPort)
	dstPort := uint16(udp.DstPort)
	streamID := fmt.Sprintf("%s:%d-%s:%d", srcIP, srcPort, dstIP, dstPort)
	reverseID := fmt.Sprintf("%s:%d-%s:%d", dstIP, dstPort, srcIP, srcPort)

	var results []FingerprintResult

	for _, quicPacket := range parser.SplitQUICDatagram(udp.Payload) {
		switch {
		case parser.IsQUICHandshakePacket(quicPacket):
			certs := f.quicCertificates(streamID, reverseID, quicPacket)
			results = append(results, f.emitCertificates(certs, streamID, packet, srcIP, dstIP, srcPort, dstPort)...)
		default:
			f.recordQUICClientRandom(streamID, quicPacket)
		}
	}

	return results
}

// recordQUICClientRandom stores the client random of a client Initial packet.
//
// `parser.DecryptQUICInitialCrypto` authenticates a client Initial packet alone, and it
// declines every other packet without an error. The ClientHello starts the CRYPTO stream, so
// its first 38 bytes hold the handshake header, the legacy version and the random.
func (f *JA4XFingerprinter) recordQUICClientRandom(streamID string, quicPacket []byte) {
	fragments, _, err := parser.DecryptQUICInitialCrypto(quicPacket)
	if err != nil || len(fragments) == 0 {
		return
	}

	const (
		handshakeHeaderLength = 4
		legacyVersionLength   = 2
		randomLength          = 32
	)

	hello := parser.ReassembleCryptoFrames(fragments)
	if len(hello) < handshakeHeaderLength+legacyVersionLength+randomLength || hello[0] != parser.TLSHandshakeClientHello {
		return
	}

	if _, held := f.quicConnections[streamID]; !held && len(f.quicConnections) >= ja4xMaxStreams {
		// The table holds the connections that sent a client Initial packet and no
		// certificate yet. A flood of client Initial packets from forged sources would grow
		// it, so the table restarts at the bound, as `cleanup` restarts `streamBytes`.
		f.quicConnections = make(map[string]*ja4xQUICConnection)
	}

	random := make([]byte, randomLength)
	copy(random, hello[handshakeHeaderLength+legacyVersionLength:])

	f.quicConnections[streamID] = &ja4xQUICConnection{random: random}
}

// quicCertificates returns the certificates that the server Handshake packet completes. The
// connection table names the client direction, so reverseID is the key of the connection.
//
// It reads no connection that already produced a certificate, so the later Handshake packets
// of one connection cost one table lookup.
func (f *JA4XFingerprinter) quicCertificates(streamID, reverseID string, quicPacket []byte) [][]byte {
	connection, held := f.quicConnections[reverseID]
	if !held || len(f.certsByStream[streamID]) > 0 {
		return nil
	}

	secret, err := f.keyLog.Secret(connection.random, parser.TLS13ServerHandshakeSecretLabel)
	if err != nil {
		return nil
	}

	// A Handshake packet is a long header packet and carries its own identifier lengths, so
	// the connection identifier length argument is unused.
	frames, err := parser.DecryptQUICPacketWithSecret(quicPacket, secret, 0)
	if err != nil {
		return nil
	}

	fragments, err := parser.ParseCryptoFrames(frames)
	if err != nil || len(fragments) == 0 {
		return nil
	}

	collected, err := parser.CollectCryptoFragments(connection.fragments, fragments)
	if err != nil {
		delete(f.quicConnections, reverseID)

		return nil
	}

	connection.fragments = collected

	return ja4xCertificatesInTLS13Handshake(parser.ReassembleCryptoFrames(collected))
}
