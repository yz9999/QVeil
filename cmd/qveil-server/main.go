// Command qveil-server runs the certless post-quantum dual-stack (HTTP/3 UDP + TLS 1.3 TCP) QVeil proxy server.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"qveil/internal/config"
	qcrypto "qveil/internal/crypto"
	"qveil/internal/server"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "keygen":
			os.Exit(cmdKeygen(os.Args[2:]))
		case "validate":
			os.Exit(cmdValidate(os.Args[2:]))
		case "run":
			os.Exit(cmdRun(os.Args[2:]))
		}
	}
	os.Exit(cmdRun(os.Args[1:]))
}

func cmdKeygen(args []string) int {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	host := fs.String("host", "YOUR_SERVER_IP", "Public IPv4/IPv6 or hostname for qveil:// URI")
	port := fs.Int("port", 38492, "Primary public UDP+TCP dual-stack port")
	hop := fs.String("hop", "", "Optional UDP port-hopping range (e.g. 25000-45000)")
	hopInt := fs.String("hop-int", "15-40", "Port-hopping interval range in seconds")
	sni := fs.String("sni", "www.cloudflare.com", "HTTP/3 & TLS 1.3 SNI and masquerade origin hostname")
	tag := fs.String("tag", "QVeil-Go-Node", "Display name in qveil:// URI")
	_ = fs.Parse(args)

	sk, pk, sid, err := qcrypto.GenerateServerCredentials()
	if err != nil {
		fmt.Fprintf(os.Stderr, "keygen error: %v\n", err)
		return 1
	}
	skB64 := config.EncodeKey32(sk[:])
	pkB64 := config.EncodeKey32(pk[:])
	sidHex := hex.EncodeToString(sid[:])
	uri := config.BuildShareURIWithHop(pk, sid, *host, *port, *sni, *hop, *hopInt, *tag)

	sampleCfg := map[string]any{
		"listen":              fmt.Sprintf("0.0.0.0:%d", *port),
		"workers":             0,
		"private_key":         skB64,
		"users":               []map[string]string{{"name": "default", "short_id": sidHex}},
		"masquerade_upstream": fmt.Sprintf("%s:443", *sni),
		"fec_mode":            "auto",
		"fec_k":               4,
		"tx_mbps":             0,
		"block_private_ips":   true,
		"admin_listen":        "127.0.0.1:9100",
	}
	cfgJSON, _ := json.MarshalIndent(sampleCfg, "", "  ")

	fmt.Println("// === QVeil Go Post-Quantum Certless Credentials ===")
	fmt.Printf("// Public Key (Client): %s\n", pkB64)
	fmt.Printf("// Short ID:            %s\n\n", sidHex)
	fmt.Println("// === Save as server.jsonc ===")
	fmt.Println(string(cfgJSON))
	fmt.Println("\n// === Client Share URI ===")
	fmt.Println(uri)
	return 0
}

func cmdValidate(args []string) int {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	cfgPath := fs.String("c", "server.jsonc", "Path to server.jsonc")
	_ = fs.Parse(args)

	cfg, err := config.LoadServerConfig(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "INVALID config (%s): %v\n", *cfgPath, err)
		return 1
	}
	skRaw, _ := config.DecodeKey32(cfg.PrivateKey)
	pk, err := qcrypto.PublicKeyFromPrivate(skRaw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "INVALID private_key: %v\n", err)
		return 1
	}
	fmt.Printf("OK: listen=%s tcp_fallback=%v strict_1rtt_pq=%v users=%d masquerade=%s derived_public_key=%s\n",
		cfg.Listen, !cfg.DisableTCP, !cfg.Enable0RTT, len(cfg.Users), cfg.MasqueradeUpstream, config.EncodeKey32(pk[:]))
	return 0
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("qveil-server", flag.ExitOnError)
	cfgPath := fs.String("c", "", "Path to server.jsonc config file")
	listen := fs.String("listen", "0.0.0.0:38492", "Primary UDP+TCP dual-stack listen address")
	hopPorts := fs.String("hop-ports", "", "Optional native multi-port UDP bind range/list (e.g. 30000-30031)")
	disableTCP := fs.Bool("disable-tcp", false, "Disable same-port TCP TLS 1.3 fallback listener")
	enable0RTT := fs.Bool("enable-0rtt", false, "Allow 0-RTT early data (default false = Strict 1-RTT Pure PQ)")
	workers := fs.Int("workers", 0, "SO_REUSEPORT UDP worker count (0 = auto NumCPU up to 8)")
	privKey := fs.String("private-key", "", "32-byte Base64URL server private key")
	shortIDs := fs.String("short-ids", "", "Comma-separated 16-hex-char short_ids")
	masquerade := fs.String("masquerade", "www.cloudflare.com:443", "Real HTTP/3 & TLS 1.3 origin host:port for active probes")
	txMbps := fs.Float64("tx-mbps", 0, "Brutal target pacing rate in Mbps (0 = auto BBR-Lite)")
	fecMode := fs.String("fec", "auto", "Adaptive XOR-FEC mode: auto | always | off")
	admin := fs.String("admin", "", "Optional localhost metrics HTTP listen addr (e.g. 127.0.0.1:9100)")
	allowPriv := fs.Bool("allow-private-ips", false, "Allow outbound proxy connections to private/loopback IPs")
	debugLog := fs.Bool("debug", false, "Enable debug structured logging")
	_ = fs.Parse(args)

	level := slog.LevelInfo
	if *debugLog {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	var cfg *config.ServerConfig
	var err error
	if *cfgPath != "" {
		cfg, err = config.LoadServerConfig(*cfgPath)
		if err != nil {
			logger.Error("failed to load server config", "path", *cfgPath, "err", err)
			return 1
		}
	} else {
		if *privKey == "" || *shortIDs == "" {
			fmt.Fprintln(os.Stderr, "Usage: qveil-server -c server.jsonc  OR  qveil-server keygen")
			fs.PrintDefaults()
			return 2
		}
		blockPriv := !*allowPriv
		cfg = &config.ServerConfig{
			Listen:             *listen,
			HopPorts:           *hopPorts,
			DisableTCP:         *disableTCP,
			Enable0RTT:         *enable0RTT,
			Workers:            *workers,
			PrivateKey:         *privKey,
			MasqueradeUpstream: *masquerade,
			TxMbps:             *txMbps,
			FECMode:            *fecMode,
			AdminListen:        *admin,
			BlockPrivateIPs:    &blockPriv,
		}
		for idx, part := range strings.Split(*shortIDs, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				cfg.Users = append(cfg.Users, config.UserEntry{
					Name:    fmt.Sprintf("cli-%d", idx+1),
					ShortID: part,
				})
			}
		}
	}

	srv, err := server.New(cfg, logger, listenPacketPlatform)
	if err != nil {
		logger.Error("server initialization failed", "err", err)
		return 1
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := srv.Start(ctx); err != nil {
		logger.Error("server failed to start", "err", err)
		return 1
	}

	sigCh := make(chan os.Signal, 2)
	notifyServerSignals(sigCh)

	for sig := range sigCh {
		if isReloadSignal(sig) {
			if *cfgPath == "" {
				logger.Warn("received SIGHUP without -c config file; skipping reload")
				continue
			}
			reloaded, err := config.LoadServerConfig(*cfgPath)
			if err != nil {
				logger.Error("SIGHUP config parse failed; keeping active credentials", "err", err)
				continue
			}
			if err := srv.ReloadUsers(reloaded.Users); err != nil {
				logger.Error("SIGHUP user reload failed", "err", err)
			}
			continue
		}
		logger.Info("shutting down QVeil server gracefully", "signal", sig.String())
		break
	}

	_ = srv.Close()
	return 0
}
