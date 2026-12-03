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
	"strconv"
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

	// 1. Mock real HTTP/3 UDP upstream server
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

	// 3. Start QVeil Go Server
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

	// 5. Insert an artificial Lossy UDP Link (dropping 1 in 6 Short-Header packets & inspecting QUIC Handshake mimic!)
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
	var sawC2SHandshakeMimic, sawS2CHandshakeMimic atomic.Bool
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, err := lossyFront.ReadFromUDP(buf)
			if err != nil {
				return
			}
			ac := *a
			cliUDPAddr.Store(&ac)
			if wire.IsQUICHandshakePacket(buf[:n]) {
				sawC2SHandshakeMimic.Store(true)
			}
			cnt := fwdCnt.Add(1)
			if (buf[0]&0xC0) == 0x40 && cnt%6 == 3 {
				continue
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
			if wire.IsQUICHandshakePacket(buf[:n]) {
				sawS2CHandshakeMimic.Store(true)
			}
			cnt := fwdCnt.Add(1)
			if (buf[0]&0xC0) == 0x40 && cnt%7 == 4 {
				continue
			}
			if dst := cliUDPAddr.Load(); dst != nil {
				_, _ = lossyFront.WriteToUDP(buf[:n], dst)
			}
		}
	}()

	// 6. Start Go Client in UDP mode with Strict 1-RTT Pure PQ (Enable0RTT=false)
	cliCfg := &config.ClientConfig{
		Server:        lossyFront.LocalAddr().String(),
		TransportMode: "udp",
		PublicKey:     config.EncodeKey32(pk[:]),
		ShortID:       hex.EncodeToString(sid[:]),
		SNI:           "www.cloudflare.com",
		SocksListen:   "127.0.0.1:0",
		FECMode:       "always",
		FECK:          4,
		TxMbps:        200,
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

	if !sawS2CHandshakeMimic.Load() || !sawC2SHandshakeMimic.Load() {
		t.Fatalf("expected both server and client QUIC Long-Header Handshake (0xE0) flights on wire: s2c=%v c2s=%v",
			sawS2CHandshakeMimic.Load(), sawC2SHandshakeMimic.Load())
	}

	// 8. Test SOCKS5 UDP ASSOCIATE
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

func TestPortHoppingAndUnlinkableDCIDRotationUnderLoad(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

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
		DisableTCP:         true,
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

	cliCfg := &config.ClientConfig{
		Server:        srv.BoundUDPAddr().String(),
		TransportMode: "udp",
		HopPorts:      hopSpec,
		HopMinMs:      22,
		HopMaxMs:      38,
		PublicKey:     config.EncodeKey32(pk[:]),
		ShortID:       hex.EncodeToString(sid[:]),
		SNI:           "www.cloudflare.com",
		SocksListen:   "127.0.0.1:0",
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
		t.Fatalf("stream failed during dynamic port+DCID hopping: %v", e)
	}

	if cli.HopCount() < 2 {
		t.Fatalf("expected >= 2 dynamic UDP port hops, got %d", cli.HopCount())
	}
	if cli.DCIDRotationCount() < 2 || srv.Metrics.CIDRotationsTotal.Load() < 2 {
		t.Fatalf("expected >= 2 unlinkable DCID rotations, client=%d server=%d",
			cli.DCIDRotationCount(), srv.Metrics.CIDRotationsTotal.Load())
	}
}

func TestSamePortTCPOriginSpliceAndAutoFallbackWhenUDPBlocked(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Mock real upstream TCP HTTPS/HTTP server (verifies byte-exact TCP active probe splicing!)
	origTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origTCP.Close()
	go func() {
		for {
			c, err := origTCP.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				buf, _ = io.ReadAll(conn); n := len(buf)
				_, _ = conn.Write(append([]byte("UPSTREAM-TCP-ORIGIN:"), buf[:min(n, 32)]...))
			}(c)
		}
	}()

	// 2. Target TCP & UDP echo servers for proxied traffic
	targetTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetTCP.Close()
	go func() {
		for {
			c, err := targetTCP.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				b, _ := io.ReadAll(conn)
				_, _ = conn.Write(append([]byte("FALLBACK-TCP-OK:"), b...))
			}(c)
		}
	}()

	targetUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer targetUDP.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, a, err := targetUDP.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = targetUDP.WriteToUDP(append([]byte("FALLBACK-UDP-OK:"), buf[:n]...), a)
		}
	}()

	// 3. Start Dual-Stack QVeil Server on `127.0.0.1:0` (coordinates identical UDP & TCP port!)
	sk, pk, sid, err := qcrypto.GenerateServerCredentials()
	if err != nil {
		t.Fatal(err)
	}
	blockPriv := false
	srvCfg := &config.ServerConfig{
		Listen:             "127.0.0.1:0",
		Workers:            1,
		PrivateKey:         config.EncodeKey32(sk[:]),
		Users:              []config.UserEntry{{Name: "dualstack", ShortID: hex.EncodeToString(sid[:])}},
		MasqueradeUpstream: origTCP.Addr().String(),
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

	if srv.BoundTCPAddr() == nil || srv.BoundUDPAddr().Port != srv.BoundTCPAddr().Port {
		t.Fatalf("expected coordinated same-port UDP (%v) and TCP (%v) listeners", srv.BoundUDPAddr(), srv.BoundTCPAddr())
	}

	// 4. Active Probe Test #1 (HTTP GET scanner on TCP) & #2 (Unauthorized TLS 1.3 ClientHello on TCP)
	p1, err := net.DialTimeout("tcp", srv.BoundTCPAddr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	httpReq := []byte("GET / HTTP/1.1\r\nHost: www.cloudflare.com\r\n\r\n")
	_, _ = p1.Write(httpReq)
	_ = p1.(*net.TCPConn).CloseWrite()
	rep1, _ := io.ReadAll(p1)
	_ = p1.Close()
	if !bytes.HasPrefix(rep1, []byte("UPSTREAM-TCP-ORIGIN:GET / HTTP/1.1")) {
		t.Fatalf("TCP HTTP GET probe was not transparently spliced to upstream: %q", rep1)
	}

	_, wrongPK, wrongSID, _ := qcrypto.GenerateServerCredentials()
	badHS, _ := qcrypto.InitiateClientHandshake(wrongPK, wrongSID, 0)
	badCH := wire.WrapTLSRecord(wire.TLSRecordHandshake, 0x01,
		wire.BuildTLS13TCPClientHello("www.cloudflare.com", badHS.ClientRandom, badHS.SessionIDToken, badHS.KeyShare0x11EC[:]))
	p2, err := net.DialTimeout("tcp", srv.BoundTCPAddr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = p2.Write(badCH)
	_ = p2.(*net.TCPConn).CloseWrite()
	rep2, _ := io.ReadAll(p2)
	_ = p2.Close()
	if !bytes.HasPrefix(rep2, []byte("UPSTREAM-TCP-ORIGIN:")) || srv.Metrics.TCPProbesMasqueraded.Load() < 2 {
		t.Fatalf("TCP TLS probe was not spliced cleanly: rep=%q count=%d", rep2, srv.Metrics.TCPProbesMasqueraded.Load())
	}

	// 5. Simulate an ISP Firewall that drops 100% of UDP packets while allowing TCP on the same port!
	fwTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fwTCP.Close()
	fwPort := fwTCP.Addr().(*net.TCPAddr).Port
	fwUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: fwPort})
	if err != nil {
		t.Fatal(err)
	}
	defer fwUDP.Close()

	// Drop 100% of UDP packets arriving at fwUDP!
	go func() {
		sink := make([]byte, 2048)
		for {
			if _, _, err := fwUDP.ReadFromUDP(sink); err != nil {
				return
			}
		}
	}()
	// Forward TCP connections from fwTCP -> srv.BoundTCPAddr()
	go func() {
		for {
			inConn, err := fwTCP.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				outConn, err := net.DialTimeout("tcp", srv.BoundTCPAddr().String(), 2*time.Second)
				if err != nil {
					return
				}
				defer outConn.Close()
				var w sync.WaitGroup
				w.Add(2)
				go func() { defer w.Done(); _, _ = io.Copy(outConn, c); _ = outConn.(*net.TCPConn).CloseWrite() }()
				go func() { defer w.Done(); _, _ = io.Copy(c, outConn); _ = c.(*net.TCPConn).CloseWrite() }()
				w.Wait()
			}(inConn)
		}
	}()

	// 6. Start Client in default `auto` mode pointing at `127.0.0.1:<fwPort>` (100% UDP blocked!)
	cliCfg := &config.ClientConfig{
		Server:                net.JoinHostPort("127.0.0.1", strconv.Itoa(fwPort)),
		TransportMode:         "auto",
		UDPHandshakeTimeoutMs: 220,
		PublicKey:             config.EncodeKey32(pk[:]),
		ShortID:               hex.EncodeToString(sid[:]),
		SNI:                   "www.cloudflare.com",
		SocksListen:           "127.0.0.1:0",
	}
	cli, err := client.New(cliCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(); err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// 7. Verify SOCKS5 TCP CONNECT automatically triggers TCP TLS 1.3 fallback and transfers 32 KiB cleanly!
	socksAddr := cli.BoundSocksAddr().String()
	sc, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
	var r2 [2]byte
	_, _ = io.ReadFull(sc, r2[:])
	_, _ = sc.Write(wire.AppendAddress([]byte{0x05, 0x01, 0x00}, "127.0.0.1", uint16(targetTCP.Addr().(*net.TCPAddr).Port)))
	var r10 [10]byte
	if _, err := io.ReadFull(sc, r10[:]); err != nil || r10[1] != 0x00 {
		t.Fatalf("SOCKS5 connect over auto TCP fallback failed: err=%v rep=%v", err, r10)
	}
	payload := make([]byte, 32*1024)
	_, _ = rand.Read(payload)
	_, _ = sc.Write(payload)
	_ = sc.(*net.TCPConn).CloseWrite()
	gotTCP, err := io.ReadAll(sc)
	_ = sc.Close()
	if err != nil || !bytes.Equal(gotTCP, append([]byte("FALLBACK-TCP-OK:"), payload...)) {
		t.Fatalf("TCP payload mismatch over outer TCP TLS 1.3 fallback: err=%v len=%d", err, len(gotTCP))
	}

	if cli.ActiveTransport() != "tcp" || cli.TCPFallbackCount() != 1 || srv.Metrics.TCPFallbackSessions.Load() != 1 {
		t.Fatalf("expected active outer TCP fallback session: mode=%s cliFallbacks=%d srvFallbacks=%d",
			cli.ActiveTransport(), cli.TCPFallbackCount(), srv.Metrics.TCPFallbackSessions.Load())
	}

	// 8. Verify SOCKS5 UDP ASSOCIATE also tunnels UDP datagrams seamlessly over outer TCP TLS 1.3!
	ctrl, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00})
	_, _ = io.ReadFull(ctrl, r2[:])
	_, _ = ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var assoc [10]byte
	if _, err := io.ReadFull(ctrl, assoc[:]); err != nil {
		t.Fatal(err)
	}
	rIP := netip.AddrFrom4([4]byte{assoc[4], assoc[5], assoc[6], assoc[7]})
	rPort := binary.BigEndian.Uint16(assoc[8:10])
	uRelay, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(rIP, rPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer uRelay.Close()

	uHdr := wire.AppendAddress([]byte{0x00, 0x00, 0x00}, "127.0.0.1", uint16(targetUDP.LocalAddr().(*net.UDPAddr).Port))
	uMsg := []byte("dns-query-over-tcp-tls13-fallback")
	_, _ = uRelay.Write(append(uHdr, uMsg...))
	_ = uRelay.SetReadDeadline(time.Now().Add(3 * time.Second))
	uRx := make([]byte, 2048)
	un, err := uRelay.Read(uRx)
	if err != nil {
		t.Fatalf("SOCKS5 UDP over outer TCP fallback failed: %v", err)
	}
	_, _, off, err := wire.DecodeAddress(uRx[:un], 3)
	if err != nil || !bytes.Equal(uRx[off:un], append([]byte("FALLBACK-UDP-OK:"), uMsg...)) {
		t.Fatalf("SOCKS5 UDP response mismatch over outer TCP fallback")
	}
}
