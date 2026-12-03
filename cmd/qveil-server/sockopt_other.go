//go:build !linux || !(amd64 || arm64 || riscv64 || 386 || arm)

package main

import (
	"context"
	"net"
)

func listenPacketPlatform(_ context.Context, addr string, bufBytes int) (*net.UDPConn, error) {
	uaddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	uconn, err := net.ListenUDP("udp", uaddr)
	if err != nil {
		return nil, err
	}
	if bufBytes > 0 {
		_ = uconn.SetReadBuffer(bufBytes)
		_ = uconn.SetWriteBuffer(bufBytes)
	}
	return uconn, nil
}
