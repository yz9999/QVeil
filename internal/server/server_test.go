package server_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qveil/internal/client"
	"qveil/internal/config"
	qcrypto "qveil/internal/crypto"
	"qveil/internal/server"
	"qveil/internal/wire"
)

func TestOutboundACLBlocksPrivateAndMetadataIPs(t *testing.T) {
	acl := server.NewOutboundACL(true)
	blocked := []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1"}
	for _, ip := range blocked {
		if _, err := acl.ResolveAndVerify(context.Background(), ip, 443); err == nil {
			t.Fatalf("expected %s to be blocked by OutboundACL", ip)
		}
	}
	if ap, err := acl.ResolveAndVerify(context.Background(), "1.1.1.1", 443); err != nil || ap.Port() != 443 {
		t.Fatalf("expected public IP 1.1.1.1 to be permitted, got err=%v", err)
	}
}

func TestActiveProbeMasqueradeAndLossyE2ESocks5TCPAndUDP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Mock real HTTP/3 upstream server
	origConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer origConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := origConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			reply := append([]byte("ORIGIN-H3-CERT:"), buf[:min(24, n)]...)
			_, _ = origConn.WriteToUDP(reply, addr)
		}
	}()

	// 2. Target TCP echo server & Target UDP echo server
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				body, _ := io.ReadAll(conn)
				_, _ = conn.Write(append([]byte("TCP-ECHO:"), body...))
			}(c)
		}
	}()

	udpTarget, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpTarget.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := udpTarget.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpTarget.WriteToUDP(append([]byte("UDP-ECHO:"), buf[:n]...), addr)
		}
	}()

	// 3. Start QVeil Go Server (allow loopback targets for local E2E testing + enable /healthz & /metrics)
	sk, pk, sid, err := qcrypto.GenerateServerCredentials()
	if err != nil {
		t.Fatal(err)
	}
	blockPriv := false
	srvCfg := &config.ServerConfig{
		Listen:             "127.0.0.1:0",
		Workers:            1,
		PrivateKey:         config.EncodeKey32(sk[:]),
		Users:              []config.UserEntry{{Name: "tester", ShortID: hex.EncodeToString(sid[:])}},
		MasqueradeUpstream: origConn.LocalAddr().String(),
		FECMode:            "always",
		FECK:               4,
		TxMbps:             200,
		BlockPrivateIPs:    &blockPriv,
		AdminListen:        "127.0.0.1:0",
	}
	srv, err := server.New(srvCfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 4. Verify active censor probe with wrong public key gets transparently spliced to HTTP/3 origin!
	_, wrongPK, wrongSID, _ := qcrypto.GenerateServerCredentials()
	fakeHS, _ := qcrypto.InitiateClientHandshake(wrongPK, wrongSID, 0)
	var dcid, scid [wire.CIDLen]byte
	_, _ = rand.Read(dcid[:])
	_, _ = rand.Read(scid[:])
	fakeCH := wire.BuildTLS13ClientHello("www.cloudflare.com", fakeHS.ClientRandom, fakeHS.SessionIDToken, fakeHS.KeyShare0x11EC[:], scid[:])
	fp0, _ := wire.PackQUICInitialPacket(dcid[:], scid[:], 0, 0, fakeCH[:950], dcid[:], "client in", 1200)
	fp1, _ := wire.PackQUICInitialPacket(dcid[:], scid[:], 1, 950, fakeCH[950:], dcid[:], "client in", 1200)

	proberConn, err := net.DialUDP("udp", nil, srv.BoundUDPAddr())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = proberConn.Write(fp0)
	_, _ = proberConn.Write(fp1)
	_ = proberConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	probeBuf := make([]byte, 2048)
	pn, err := proberConn.Read(probeBuf)
	_ = proberConn.Close()
	if err != nil || !bytes.HasPrefix(probeBuf[:pn], []byte("ORIGIN-H3-CERT:")) {
		t.Fatalf("expected transparent HTTP/3 origin response, got err=%v data=%q", err, probeBuf[:pn])
	}

	// 5. Insert an artificial Lossy UDP Link (dropping 1 in 6 Short-Header packets!)
	lossyFront, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer lossyFront.Close()
	lossyBack, err := net.DialUDP("udp", nil, srv.BoundUDPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer lossyBack.Close()

	var cliUDPAddr atomic.Pointer[net.UDPAddr]
	var fwdCnt atomic.Uint64
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, err := lossyFront.ReadFromUDP(buf)
			if err != nil {
				return
			}
			ac := *a
			cliUDPAddr.Store(&ac)
			cnt := fwdCnt.Add(1)
			if (buf[0]&0xC0) == 0x40 && cnt%6 == 3 {
				continue // Drop 1-RTT packet!
			}
			_, _ = lossyBack.Write(buf[:n])
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, err := lossyBack.Read(buf)
			if err != nil {
				return
			}
			cnt := fwdCnt.Add(1)
			if (buf[0]&0xC0) == 0x40 && cnt%7 == 4 {
				continue // Drop return 1-RTT packet!
			}
			if dst := cliUDPAddr.Load(); dst != nil {
				_, _ = lossyFront.WriteToUDP(buf[:n], dst)
			}
		}
	}()

	// 6. Start Go Client pointing at the Lossy UDP Link
	cliCfg := &config.ClientConfig{
		Server:      lossyFront.LocalAddr().String(),
		PublicKey:   config.EncodeKey32(pk[:]),
		ShortID:     hex.EncodeToString(sid[:]),
		SNI:         "www.cloudflare.com",
		SocksListen: "127.0.0.1:0",
		FECMode:     "always",
		FECK:        4,
		TxMbps:      200,
	}
	cli, err := client.New(cliCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(); err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	socksAddr := cli.BoundSocksAddr().String()
	tcpTargetPort := uint16(tcpLn.Addr().(*net.TCPAddr).Port)

	// 7. Run 3 concurrent 48 KiB SOCKS5 TCP transfers across the lossy link!
	var wg sync.WaitGroup
	errCh := make(chan error, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			payload := make([]byte, 48*1024)
			_, _ = rand.Read(payload)

			sc, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
			if err != nil {
				errCh <- err
				return
			}
			defer sc.Close()

			_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
			var rep2 [2]byte
			if _, err := io.ReadFull(sc, rep2[:]); err != nil {
				errCh <- err
				return
			}
			req := wire.AppendAddress([]byte{0x05, 0x01, 0x00}, "127.0.0.1", tcpTargetPort)
			_, _ = sc.Write(req)
			var rep10 [10]byte
			if _, err := io.ReadFull(sc, rep10[:]); err != nil {
				errCh <- err
				return
			}
			_, _ = sc.Write(payload)
			_ = sc.(*net.TCPConn).CloseWrite()

			got, err := io.ReadAll(sc)
			if err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(got, append([]byte("TCP-ECHO:"), payload...)) {
				errCh <- io.ErrUnexpectedEOF
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("SOCKS5 TCP over lossy link failed: %v", e)
	}

	// 8. Test SOCKS5 UDP ASSOCIATE (both single small datagram with 12ms tail-flush FEC + 3000B fragmented UDP!)
	ctrl, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00})
	var g2 [2]byte
	_, _ = io.ReadFull(ctrl, g2[:])
	_, _ = ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var assocRep [10]byte
	if _, err := io.ReadFull(ctrl, assocRep[:]); err != nil {
		t.Fatal(err)
	}
	relayIP := netip.AddrFrom4([4]byte{assocRep[4], assocRep[5], assocRep[6], assocRep[7]})
	relayPort := binary.BigEndian.Uint16(assocRep[8:10])
	relayUDP, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(relayIP, relayPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer relayUDP.Close()

	udpTargetPort := uint16(udpTarget.LocalAddr().(*net.UDPAddr).Port)
	socksUDPHdr := wire.AppendAddress([]byte{0x00, 0x00, 0x00}, "127.0.0.1", udpTargetPort)

	for _, sz := range []int{48, 3000} {
		msg := make([]byte, sz)
		_, _ = rand.Read(msg)
		_, _ = relayUDP.Write(append(append([]byte(nil), socksUDPHdr...), msg...))
		_ = relayUDP.SetReadDeadline(time.Now().Add(3 * time.Second))
		rxBuf := make([]byte, 8192)
		rn, err := relayUDP.Read(rxBuf)
		if err != nil {
			t.Fatalf("SOCKS5 UDP size=%d failed: %v", sz, err)
		}
		_, _, off, err := wire.DecodeAddress(rxBuf[:rn], 3)
		if err != nil || !bytes.Equal(rxBuf[off:rn], append([]byte("UDP-ECHO:"), msg...)) {
			t.Fatalf("SOCKS5 UDP echo mismatch for size=%d", sz)
		}
	}

	// 9. Verify `/metrics` endpoint & hot-reload `ReloadUsers`
	resp, err := http.Get("http://" + srv.BoundAdminAddr() + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	metricsBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !bytes.Contains(metricsBody, []byte("qveil_handshakes_accepted_total 1")) {
		t.Fatalf("unexpected /metrics output:\n%s", string(metricsBody))
	}

	if err := srv.ReloadUsers([]config.UserEntry{{Name: "rotated", ShortID: "0123456789abcdef"}}); err != nil {
		t.Fatalf("ReloadUsers failed: %v", err)
	}
}

func TestPortHoppingZeroDropUnderConcurrentLoad(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Find 6 free high UDP ports on 127.0.0.1 for native multi-port server binding
	var freePorts []string
	var basePort string
	for i := 0; i < 6; i++ {
		uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		p := uc.LocalAddr().(*net.UDPAddr).Port
		_ = uc.Close()
		ps := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(p)).String()
		if i == 0 {
			basePort = ps
		} else {
			_, portOnly, _ := net.SplitHostPort(ps)
			freePorts = append(freePorts, portOnly)
		}
	}
	hopSpec := ""
	for i, p := range freePorts {
		if i > 0 {
			hopSpec += ","
		}
		hopSpec += p
	}

	// Slow-streaming TCP echo server (drips chunks over ~220ms so multiple 40ms port hops fire mid-stream!)
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				body, _ := io.ReadAll(conn)
				chunk := len(body) / 4
				for off := 0; off < len(body); off += chunk {
					end := min(len(body), off+chunk)
					_, _ = conn.Write(body[off:end])
					time.Sleep(45 * time.Millisecond)
				}
			}(c)
		}
	}()

	sk, pk, sid, err := qcrypto.GenerateServerCredentials()
	if err != nil {
		t.Fatal(err)
	}
	blockPriv := false
	srvCfg := &config.ServerConfig{
		Listen:             basePort,
		HopPorts:           hopSpec,
		Workers:            1,
		PrivateKey:         config.EncodeKey32(sk[:]),
		Users:              []config.UserEntry{{Name: "hopper", ShortID: hex.EncodeToString(sid[:])}},
		MasqueradeUpstream: "127.0.0.1:9",
		FECMode:            "auto",
		BlockPrivateIPs:    &blockPriv,
	}
	srv, err := server.New(srvCfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	if len(srv.BoundAllUDPPorts()) < 3 {
		t.Fatalf("expected multiple bound native hop ports, got %v", srv.BoundAllUDPPorts())
	}

	// Configure Client to hop rapidly every 35-55ms during active streams!
	cliCfg := &config.ClientConfig{
		Server:      srv.BoundUDPAddr().String(),
		HopPorts:    hopSpec,
		HopMinMs:    35,
		HopMaxMs:    55,
		PublicKey:   config.EncodeKey32(pk[:]),
		ShortID:     hex.EncodeToString(sid[:]),
		SNI:         "www.cloudflare.com",
		SocksListen: "127.0.0.1:0",
	}
	cli, err := client.New(cliCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(); err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	socksAddr := cli.BoundSocksAddr().String()
	tcpPort := uint16(tcpLn.Addr().(*net.TCPAddr).Port)

	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			payload := make([]byte, 32*1024)
			_, _ = rand.Read(payload)

			sc, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
			if err != nil {
				errCh <- err
				return
			}
			defer sc.Close()
			_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
			var r2 [2]byte
			_, _ = io.ReadFull(sc, r2[:])
			_, _ = sc.Write(wire.AppendAddress([]byte{0x05, 0x01, 0x00}, "127.0.0.1", tcpPort))
			var r10 [10]byte
			_, _ = io.ReadFull(sc, r10[:])

			_, _ = sc.Write(payload)
			_ = sc.(*net.TCPConn).CloseWrite()

			got, err := io.ReadAll(sc)
			if err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(got, payload) {
				errCh <- io.ErrUnexpectedEOF
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("stream failed during dynamic port hopping: %v", e)
	}

	if cli.HopCount() < 2 {
		t.Fatalf("expected >= 2 dynamic UDP port hops during transfer, got %d", cli.HopCount())
	}
	if srv.Metrics.PortMigrationsTotal.Load() < 2 {
		t.Fatalf("expected server to observe >= 2 port migrations, got %d", srv.Metrics.PortMigrationsTotal.Load())
	}
}
