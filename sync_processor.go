package ja4plus

import (
	"sync"

	"github.com/gopacket/gopacket"
)

// SyncProcessor wraps a Processor and serializes every call with one mutex.
// Every method is safe to call from any number of goroutines at the same time.
// One Processor for each shard gives higher throughput, because the per-packet path
// then acquires no lock. Route packets to the shards with GetShardKey.
// A SyncProcessor exposes no way to reach the inner Processor, because a caller who
// reaches it can break the contract.
type SyncProcessor struct {
	mu   sync.Mutex
	proc *Processor
}

// NewSyncProcessor returns a SyncProcessor that holds a new Processor.
// It passes each option to NewProcessor, so one option type serves both constructors.
// A caller that states no option receives a SyncProcessor with no key log.
func NewSyncProcessor(options ...ProcessorOption) *SyncProcessor {
	return &SyncProcessor{proc: NewProcessor(options...)}
}

// ensure fills the Processor that the constructor fills.
// A caller who writes `var p SyncProcessor` reaches a nil pointer, and a method call on
// it dereferences that pointer. Every exported method calls this method under the mutex.
func (p *SyncProcessor) ensure() {
	if p.proc == nil {
		p.proc = NewProcessor()
	}
}

// ProcessPacket runs every fingerprinter on the packet and returns the results with any
// non-fatal errors. It holds the mutex for the whole call, so a result never escapes
// while another goroutine changes the fingerprinter state.
func (p *SyncProcessor) ProcessPacket(packet gopacket.Packet) ([]FingerprintResult, []error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ensure()

	return p.proc.ProcessPacket(packet)
}

// Reset clears the state of every fingerprinter.
// The mutex serializes it against a ProcessPacket call. It runs before that call or
// after it, and never during it.
func (p *SyncProcessor) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ensure()

	p.proc.Reset()
}

// CleanupConnection removes the state of the connection from every fingerprinter.
// Call it when the monitor evicts a connection, because state with no removal path leaks
// in a long-running monitor.
func (p *SyncProcessor) CleanupConnection(srcIP string, srcPort uint16, dstIP string, dstPort uint16, proto string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ensure()

	p.proc.CleanupConnection(srcIP, srcPort, dstIP, dstPort, proto)
}

// CloseOpenWindows returns the value of the window that each fingerprinter holds open.
// Call it when the packet source ends, because a connection whose last window never reaches
// the threshold holds that window open.
// The mutex serializes it against a ProcessPacket call, so no result escapes while another
// goroutine changes the fingerprinter state.
func (p *SyncProcessor) CloseOpenWindows() []FingerprintResult {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ensure()

	return p.proc.CloseOpenWindows()
}

// CloseConnectionWindow returns the value of the window that one connection holds open, and
// it then removes the connection.
// Call it when the monitor evicts a connection, because CleanupConnection emits nothing and
// the open window is then lost.
// The mutex serializes it against a ProcessPacket call, so no result escapes while another
// goroutine changes the fingerprinter state.
func (p *SyncProcessor) CloseConnectionWindow(srcIP string, srcPort uint16, dstIP string, dstPort uint16, proto string) []FingerprintResult {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ensure()

	return p.proc.CloseConnectionWindow(srcIP, srcPort, dstIP, dstPort, proto)
}

// GetShardKey returns one routing key for both directions of the connection.
// An ICMP error message that quotes a TCP header returns the key of the connection it names.
// It returns an empty string for a packet that carries neither a TCP layer nor a UDP layer
// and quotes no TCP header. The caller decides what to do with an empty key.
// It takes the mutex like every other exported method, because FR-concurrency-13 states
// one rule for the whole type.
func (p *SyncProcessor) GetShardKey(packet gopacket.Packet) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ensure()

	return p.proc.GetShardKey(packet)
}
