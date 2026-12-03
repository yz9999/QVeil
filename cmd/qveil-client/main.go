// Command qveil-client runs the local SOCKS5 (TCP + UDP ASSOCIATE) tunnel client for QVeil.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"

	"qveil/internal/client"
	"qveil/internal/config"
)

func main() {
	cfgPath := flag.String("c", "", "Path to client.jsonc config file")
	uri := flag.String("u", "", "qveil:// shareable server URI")
	socks := flag.String("socks", "127.0.0.1:1080", "Local SOCKS5 TCP+UDP bind address")
	hop := flag.String("hop", "", "Override UDP port-hopping spec (e.g. 25000-45000)")
	hopInt := flag.String("hop-int", "", "Override port-hopping interval in seconds (e.g. 15-40)")
	txMbps := flag.Float64("tx-mbps", -1, "Override Brutal upload target Mbps (0 = auto BBR-Lite)")
	fecMode := flag.String("fec", "", "Override FEC mode: auto | always | off")
	debugLog := flag.Bool("debug", false, "Enable debug logging")
	flag.Parse()

	level := slog.LevelInfo
	if *debugLog {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	var cfg *config.ClientConfig
	var err error
	if *cfgPath != "" {
		cfg, err = config.LoadClientConfig(*cfgPath)
		if err != nil {
			logger.Error("failed to load client config", "err", err)
			os.Exit(1)
		}
	} else if *uri != "" {
		cfg, err = config.ParseClientURI(*uri)
		if err != nil {
			logger.Error("invalid qveil:// URI", "err", err)
			os.Exit(1)
		}
		cfg.SocksListen = *socks
	} else {
		fmt.Fprintln(os.Stderr, "Usage: qveil-client -u \"qveil://...\" --socks 127.0.0.1:1080  OR  qveil-client -c client.jsonc")
		flag.PrintDefaults()
		os.Exit(2)
	}

	if *txMbps >= 0 {
		cfg.TxMbps = *txMbps
	}
	if *fecMode != "" {
		cfg.FECMode = *fecMode
	}
	if *hop != "" {
		cfg.HopPorts = *hop
	}
	if *hopInt != "" {
		if lo, hi, hErr := config.ParseHopIntervalSpec(*hopInt); hErr == nil {
			cfg.HopMinMs, cfg.HopMaxMs = lo, hi
		}
	}

	cli, err := client.New(cfg, logger)
	if err != nil {
		logger.Error("client init failed", "err", err)
		os.Exit(1)
	}
	if err := cli.Start(); err != nil {
		logger.Error("client start failed", "err", err)
		os.Exit(1)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	<-sigCh
	_ = cli.Close()
}
