// Package config handles JSON/JSONC server & client configuration, port-hopping specs, and `qveil://` URIs.
package config

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

const DefaultShapingScheme = "stop=8 0=120-260 1=180-420,c,420-880 2=360-520,c,520-980,c,520-1080 3=96-220,c,480-960 4=450-980 5=450-980 6=480-1050 7=480-1050"

// UserEntry authorizes a client via an 8-byte hex short_id and associates a human-readable label.
type UserEntry struct {
	Name    string `json:"name"`
	ShortID string `json:"short_id"`
}

// ServerConfig defines all production parameters for the QVeil dual-stack (UDP HTTP/3 + TCP TLS 1.3) server.
type ServerConfig struct {
	Listen             string      `json:"listen"`
	HopPorts           string      `json:"hop_ports,omitempty"`
	DisableTCP         bool        `json:"disable_tcp,omitempty"`
	Enable0RTT         bool        `json:"enable_0rtt,omitempty"`
	Workers            int         `json:"workers"`
	PrivateKey         string      `json:"private_key"`
	Users              []UserEntry `json:"users"`
	ShortIDs           []string    `json:"short_ids"`
	MasqueradeUpstream string      `json:"masquerade_upstream"`
	ShapingScheme      string      `json:"shaping_scheme"`
	TxMbps             float64     `json:"tx_mbps"`
	FECMode            string      `json:"fec_mode"`
	FECK               int         `json:"fec_k"`
	BlockPrivateIPs    *bool       `json:"block_private_ips,omitempty"`
	DialTimeoutMs      int         `json:"dial_timeout_ms"`
	SessionIdleSec     int         `json:"session_idle_sec"`
	UDPFlowIdleSec     int         `json:"udp_flow_idle_sec"`
	SocketBufBytes     int         `json:"socket_buf_bytes"`
	AdminListen        string      `json:"admin_listen"`
}

// ClientConfig defines parameters for the companion Go SOCKS5 client (Port Hopping + Dual-Stack Fallback + Strict 1-RTT PQ).
type ClientConfig struct {
	URI                   string  `json:"uri,omitempty"`
	Server                string  `json:"server"`
	TransportMode         string  `json:"transport_mode,omitempty"`
	Enable0RTT            bool    `json:"enable_0rtt,omitempty"`
	UDPHandshakeTimeoutMs int     `json:"udp_handshake_timeout_ms,omitempty"`
	HopPorts              string  `json:"hop_ports,omitempty"`
	HopMinMs              int     `json:"hop_min_ms,omitempty"`
	HopMaxMs              int     `json:"hop_max_ms,omitempty"`
	PublicKey             string  `json:"public_key"`
	ShortID               string  `json:"short_id"`
	SNI                   string  `json:"sni"`
	SocksListen           string  `json:"socks_listen"`
	ShapingScheme         string  `json:"shaping_scheme"`
	TxMbps                float64 `json:"tx_mbps"`
	FECMode               string  `json:"fec_mode"`
	FECK                  int     `json:"fec_k"`
	Tag                   string  `json:"tag"`
}

// StripJSONComments removes `//` line comments and `/* ... */` block comments outside JSON strings.
func StripJSONComments(src []byte) []byte {
	out := make([]byte, 0, len(src))
	inStr := false
	escaped := false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inStr {
			out = append(out, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			out = append(out, c)
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '/' {
			for i < len(src) && src[i] != '\n' {
				i++
			}
			if i < len(src) {
				out = append(out, '\n')
			}
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '*' {
			i += 2
			for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		out = append(out, c)
	}
	return out
}

// LoadServerConfig reads and validates a JSON/JSONC server config file.
func LoadServerConfig(path string) (*ServerConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &ServerConfig{
		Listen:             "0.0.0.0:38492",
		MasqueradeUpstream: "www.cloudflare.com:443",
		ShapingScheme:      DefaultShapingScheme,
		FECMode:            "auto",
		FECK:               4,
		DialTimeoutMs:      8000,
		SessionIdleSec:     180,
		UDPFlowIdleSec:     90,
		SocketBufBytes:     16 * 1024 * 1024,
	}
	if err := json.Unmarshal(StripJSONComments(raw), cfg); err != nil {
		return nil, fmt.Errorf("parse server config: %w", err)
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// NormalizeAndValidate fills defaults and validates cryptographic keys, short IDs, and optional hop_ports.
func (c *ServerConfig) NormalizeAndValidate() error {
	if c.Listen == "" {
		c.Listen = "0.0.0.0:38492"
	}
	if c.HopPorts != "" {
		if _, err := ParsePortHopSpec(c.HopPorts); err != nil {
			return err
		}
	}
	if c.MasqueradeUpstream == "" {
		c.MasqueradeUpstream = "www.cloudflare.com:443"
	}
	if c.ShapingScheme == "" {
		c.ShapingScheme = DefaultShapingScheme
	}
	if c.FECMode == "" {
		c.FECMode = "auto"
	}
	if c.FECK < 2 || c.FECK > 16 {
		c.FECK = 4
	}
	if c.DialTimeoutMs <= 0 {
		c.DialTimeoutMs = 8000
	}
	if c.SessionIdleSec <= 0 {
		c.SessionIdleSec = 180
	}
	if c.UDPFlowIdleSec <= 0 {
		c.UDPFlowIdleSec = 90
	}
	if c.SocketBufBytes <= 0 {
		c.SocketBufBytes = 16 * 1024 * 1024
	}
	if c.BlockPrivateIPs == nil {
		t := true
		c.BlockPrivateIPs = &t
	}
	sk, err := DecodeKey32(c.PrivateKey)
	if err != nil || len(sk) != 32 {
		return errors.New("server private_key must be a valid 32-byte Base64URL string")
	}
	for idx, sid := range c.ShortIDs {
		c.Users = append(c.Users, UserEntry{
			Name:    fmt.Sprintf("user-%d", idx+1),
			ShortID: sid,
		})
	}
	c.ShortIDs = nil
	if len(c.Users) == 0 {
		return errors.New("at least one user/short_id must be configured")
	}
	for _, u := range c.Users {
		if _, err := DecodeShortID(u.ShortID); err != nil {
			return fmt.Errorf("invalid short_id %q for user %q: %w", u.ShortID, u.Name, err)
		}
	}
	return nil
}

// NormalizeTransportMode validates and normalizes `mode` (`"auto"` [default], `"udp"`, or `"tcp"`).
func NormalizeTransportMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "auto":
		return "auto", nil
	case "udp", "h3", "quic":
		return "udp", nil
	case "tcp", "tls":
		return "tcp", nil
	default:
		return "", fmt.Errorf("unsupported transport mode %q (expected auto, udp, or tcp)", mode)
	}
}

// LoadClientConfig loads a JSON/JSONC client file (supporting embedded `uri` or explicit fields).
func LoadClientConfig(path string) (*ClientConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &ClientConfig{
		TransportMode: "auto",
		SNI:           "www.cloudflare.com",
		SocksListen:   "127.0.0.1:1080",
		ShapingScheme: DefaultShapingScheme,
		FECMode:       "auto",
		FECK:          4,
	}
	if err := json.Unmarshal(StripJSONComments(raw), cfg); err != nil {
		return nil, fmt.Errorf("parse client config: %w", err)
	}
	if cfg.URI != "" {
		fromURI, err := ParseClientURI(cfg.URI)
		if err != nil {
			return nil, err
		}
		if cfg.SocksListen != "" {
			fromURI.SocksListen = cfg.SocksListen
		}
		if cfg.TransportMode != "" && cfg.TransportMode != "auto" {
			norm, err := NormalizeTransportMode(cfg.TransportMode)
			if err != nil {
				return nil, err
			}
			fromURI.TransportMode = norm
		}
		if cfg.Enable0RTT {
			fromURI.Enable0RTT = true
		}
		if cfg.UDPHandshakeTimeoutMs > 0 {
			fromURI.UDPHandshakeTimeoutMs = cfg.UDPHandshakeTimeoutMs
		}
		if cfg.HopPorts != "" {
			fromURI.HopPorts = cfg.HopPorts
		}
		if cfg.HopMinMs > 0 {
			fromURI.HopMinMs = cfg.HopMinMs
		}
		if cfg.HopMaxMs > 0 {
			fromURI.HopMaxMs = cfg.HopMaxMs
		}
		return fromURI, nil
	}
	norm, err := NormalizeTransportMode(cfg.TransportMode)
	if err != nil {
		return nil, err
	}
	cfg.TransportMode = norm
	return cfg, nil
}

// ParseClientURI parses `qveil://<pubKeyB64>@<host>:<port>?sni=...&sid=...&mode=auto&hop=25000-45000&hop_int=15-40#Tag`.
func ParseClientURI(rawURI string) (*ClientConfig, error) {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return nil, err
	}
	if u.Scheme != "qveil" {
		return nil, errors.New("URI scheme must be qveil://")
	}
	pk := u.User.Username()
	if _, err := DecodeKey32(pk); err != nil {
		return nil, fmt.Errorf("invalid URI public key: %w", err)
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "38492"
	}
	q := u.Query()
	sni := q.Get("sni")
	if sni == "" {
		sni = "www.cloudflare.com"
	}
	sid := q.Get("sid")
	if _, err := DecodeShortID(sid); err != nil {
		return nil, fmt.Errorf("invalid URI sid: %w", err)
	}
	mode, err := NormalizeTransportMode(q.Get("mode"))
	if err != nil {
		return nil, err
	}
	enable0RTT := q.Get("zrt") == "1" || strings.EqualFold(q.Get("zrt"), "true")

	fecMode := q.Get("fec")
	if fecMode == "" {
		fecMode = "auto"
	}
	fecK := 4
	if v := q.Get("fec_k"); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil && parsed >= 2 && parsed <= 16 {
			fecK = parsed
		}
	}
	txMbps := 0.0
	if v := q.Get("tx_mbps"); v != "" {
		if parsed, err := strconv.ParseFloat(v, 64); err == nil && parsed >= 0 {
			txMbps = parsed
		}
	}
	hopSpec := q.Get("hop")
	if hopSpec != "" {
		if _, err := ParsePortHopSpec(hopSpec); err != nil {
			return nil, err
		}
	}
	hopMinMs, hopMaxMs, err := ParseHopIntervalSpec(q.Get("hop_int"))
	if err != nil {
		return nil, err
	}

	tag := u.Fragment
	if tag == "" {
		tag = "QVeil-PQ-H3"
	}
	return &ClientConfig{
		Server:        net.JoinHostPort(host, port),
		TransportMode: mode,
		Enable0RTT:    enable0RTT,
		HopPorts:      hopSpec,
		HopMinMs:      hopMinMs,
		HopMaxMs:      hopMaxMs,
		PublicKey:     pk,
		ShortID:       sid,
		SNI:           sni,
		SocksListen:   "127.0.0.1:1080",
		ShapingScheme: DefaultShapingScheme,
		TxMbps:        txMbps,
		FECMode:       fecMode,
		FECK:          fecK,
		Tag:           tag,
	}, nil
}

// BuildShareURI formats a compact single-line `qveil://` shareable credential link.
func BuildShareURI(pubKey [32]byte, shortID [8]byte, host string, port int, sni, tag string) string {
	return BuildShareURIWithHop(pubKey, shortID, host, port, sni, "", "", tag)
}

// BuildShareURIWithHop formats a `qveil://` shareable link including optional port-hopping and dual-stack parameters.
func BuildShareURIWithHop(pubKey [32]byte, shortID [8]byte, host string, port int, sni, hopSpec, hopInt, tag string) string {
	q := url.Values{}
	q.Set("sni", sni)
	q.Set("sid", hex.EncodeToString(shortID[:]))
	q.Set("fec", "auto")
	q.Set("mode", "auto")
	if hopSpec != "" {
		q.Set("hop", hopSpec)
		if hopInt == "" {
			hopInt = "15-40"
		}
		q.Set("hop_int", hopInt)
	}
	u := &url.URL{
		Scheme:   "qveil",
		User:     url.User(EncodeKey32(pubKey[:])),
		Host:     net.JoinHostPort(host, strconv.Itoa(port)),
		RawQuery: q.Encode(),
		Fragment: tag,
	}
	return u.String()
}

// EncodeKey32 encodes bytes using unpadded URL-safe Base64.
func EncodeKey32(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// DecodeKey32 decodes unpadded or padded URL-safe Base64 into a 32-byte slice.
func DecodeKey32(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("expected 32 bytes, got %d", len(b))
	}
	return b, nil
}

// DecodeShortID parses a 16-hex-character 8-byte short_id.
func DecodeShortID(s string) ([8]byte, error) {
	var out [8]byte
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 8 {
		return out, errors.New("short_id must be 16 hex chars (8 bytes)")
	}
	copy(out[:], b)
	return out, nil
}
