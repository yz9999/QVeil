//go:build linux && (amd64 || arm64 || riscv64 || 386 || arm)

package main

import (
	"context"
	"net"
	"syscall"
)

const soReusePort = 15

func listenPacketPlatform(ctx context.Context, addr string, bufBytes int) (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			err := c.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
				sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soReusePort, 1)
			})
			if err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	uconn := pc.(*net.UDPConn)
	if bufBytes > 0 {
		_ = uconn.SetReadBuffer(bufBytes)
		_ = uconn.SetWriteBuffer(bufBytes)
	}
	return uconn, nil
}
