// Package bufpool provides size-classed sync.Pool byte buffers for zero-allocation UDP & TCP hot paths.
package bufpool

import "sync"

const (
	// PacketBufSize fits standard 1500B Ethernet MTU plus headroom for coalesced datagrams.
	PacketBufSize = 2048
	// StreamBufSize is used for TCP outbound io.CopyBuffer relays.
	StreamBufSize = 32 * 1024
)

var (
	pktPool = sync.Pool{
		New: func() any {
			b := make([]byte, PacketBufSize)
			return &b
		},
	}
	streamPool = sync.Pool{
		New: func() any {
			b := make([]byte, StreamBufSize)
			return &b
		},
	}
)

// GetPacket returns a 2048-byte slice backed by sync.Pool.
func GetPacket() *[]byte {
	return pktPool.Get().(*[]byte)
}

// PutPacket returns a packet buffer to sync.Pool.
func PutPacket(b *[]byte) {
	if b == nil || cap(*b) < PacketBufSize {
		return
	}
	*b = (*b)[:PacketBufSize]
	pktPool.Put(b)
}

// GetStream returns a 32 KiB buffer for TCP stream relaying.
func GetStream() *[]byte {
	return streamPool.Get().(*[]byte)
}

// PutStream returns a 32 KiB stream buffer to sync.Pool.
func PutStream(b *[]byte) {
	if b == nil || cap(*b) < StreamBufSize {
		return
	}
	*b = (*b)[:StreamBufSize]
	streamPool.Put(b)
}
