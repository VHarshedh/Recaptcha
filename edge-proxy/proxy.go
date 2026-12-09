package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	defaultListenAddr  = ":8443"
	defaultUpstreamURL = "http://127.0.0.1:3100"
)

type edgeFPPayload struct {
	TS            int64   `json:"ts"`
	JA4Mismatch   bool    `json:"ja4Mismatch"`
	HTTP2Mismatch bool    `json:"http2Mismatch"`
	ASNRisk       float64 `json:"asnRisk"`
	FPHash        string  `json:"fpHash"`
	Method        string  `json:"method,omitempty"`
	Path          string  `json:"path,omitempty"`
	Host          string  `json:"host,omitempty"`
	IP            string  `json:"ip,omitempty"`
}

type proxyOptions struct {
	AllowedHosts  []string
	CanonicalHost string
	AllowHTTP1    bool
	RelaxGREASE   bool
}

type edgeConfig struct {
	ListenAddr string
	Upstream   *url.URL
	Cert       tls.Certificate
	Secret     []byte
	Options    proxyOptions
}

func fromHexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// parseEdgeSecret decodes a 32-byte secret encoded as 64 hex chars,
// 43-char unpadded base64url, or 44-char padded base64 (matching Node).
func parseEdgeSecret(raw string) ([]byte, error) {
	if raw == "" {
		return nil, fmt.Errorf("EDGE_FP_SECRET is required")
	}
	if len(raw) == 64 {
		out := make([]byte, 32)
		for i := 0; i < 32; i++ {
			hi, ok1 := fromHexNibble(raw[2*i])
			lo, ok2 := fromHexNibble(raw[2*i+1])
			if !ok1 || !ok2 {
				return nil, fmt.Errorf("EDGE_FP_SECRET contains invalid hex character")
			}
			out[i] = (hi << 4) | lo
		}
		return out, nil
	}
	if len(raw) == 43 {
		buf, err := base64.RawURLEncoding.Strict().DecodeString(raw)
		if err == nil && len(buf) == 32 && base64.RawURLEncoding.EncodeToString(buf) == raw {
			return buf, nil
		}
	}
	if len(raw) == 44 {
		buf, err := base64.StdEncoding.Strict().DecodeString(raw)
		if err == nil && len(buf) == 32 && base64.StdEncoding.EncodeToString(buf) == raw {
			return buf, nil
		}
	}
	return nil, fmt.Errorf("EDGE_FP_SECRET must be 32 bytes encoded as 64-char hex or base64/base64url")
}

func signEdgeFP(payload edgeFPPayload, secret []byte) (string, error) {
	if len(secret) != 32 {
		return "", fmt.Errorf("edge secret must be 32 bytes")
	}
	jsonBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	encodedPayload := base64.RawURLEncoding.EncodeToString(jsonBytes)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(encodedPayload))
	encodedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return encodedPayload + "." + encodedSig, nil
}

func extractPeerIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil || host == "" {
		host = strings.TrimSpace(remoteAddr)
	}
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		return addr.Unmap().String()
	}
	return host
}

func normalizeHostValue(raw string) (string, string, bool) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n/@\\") {
		return "", "", false
	}
	if hostname, port, err := net.SplitHostPort(trimmed); err == nil {
		if hostname == "" || port == "" {
			return "", "", false
		}
		return trimmed, hostname, true
	}
	// Bracketed IPv6 literal without port (e.g. "[::1]")
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		inner := trimmed[1 : len(trimmed)-1]
		if _, err := netip.ParseAddr(inner); err != nil {
			return "", "", false
		}
		return trimmed, trimmed, true
	}
	// Reject ambiguous colons when not bracketed (unbracketed IPv6 or extra colon)
	if strings.Contains(trimmed, ":") {
		return "", "", false
	}
	return trimmed, trimmed, true
}

func parseAllowedHosts(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		norm, _, ok := normalizeHostValue(part)
		if !ok {
			return nil, fmt.Errorf("invalid ALLOWED_HOSTS entry %q", part)
		}
		out = append(out, norm)
	}
	return out, nil
}

func hostHasPort(norm string) bool {
	_, _, err := net.SplitHostPort(norm)
	return err == nil
}

func isAllowedHost(reqHost string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	normReq, reqHostname, ok := normalizeHostValue(reqHost)
	if !ok {
		return false
	}
	for _, entry := range allowed {
		if hostHasPort(entry) {
			if normReq == entry {
				return true
			}
		} else if normReq == entry || reqHostname == entry {
			return true
		}
	}
	return false
}

func evaluateMismatches(ua string, protoMajor int, info ClientHelloInfo) (ja4Mismatch bool, http2Mismatch bool) {
	return evaluateMismatchesWithOptions(ua, protoMajor, info, proxyOptions{})
}

func evaluateMismatchesWithOptions(ua string, protoMajor int, info ClientHelloInfo, opts proxyOptions) (ja4Mismatch bool, http2Mismatch bool) {
	claimsBlinkOrSafari := strings.Contains(ua, "Chrome/") || strings.Contains(ua, "Safari/")
	claimsModernBrowser := claimsBlinkOrSafari || strings.Contains(ua, "Firefox/")

	if !info.Parsed || !claimsModernBrowser || (!opts.RelaxGREASE && claimsBlinkOrSafari && !info.HasGREASE) {
		ja4Mismatch = true
	}
	if !info.Parsed || (!opts.AllowHTTP1 && (protoMajor < 2 || !info.SupportsH2)) {
		http2Mismatch = true
	}
	return ja4Mismatch, http2Mismatch
}

func newReverseProxy(upstream *url.URL, secret []byte, nowFn func() time.Time) http.Handler {
	return newReverseProxyWithOptions(upstream, secret, nowFn, proxyOptions{})
}

func newReverseProxyWithOptions(upstream *url.URL, secret []byte, nowFn func() time.Time, opts proxyOptions) http.Handler {
	if nowFn == nil {
		nowFn = time.Now
	}
	normalizedAllowed := make([]string, 0, len(opts.AllowedHosts))
	for _, entry := range opts.AllowedHosts {
		if norm, _, ok := normalizeHostValue(entry); ok {
			normalizedAllowed = append(normalizedAllowed, norm)
		}
	}
	canonicalHost := ""
	if opts.CanonicalHost != "" {
		if norm, _, ok := normalizeHostValue(opts.CanonicalHost); ok {
			canonicalHost = norm
		}
	}

	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			origHost := pr.In.Host
			pr.SetURL(upstream)
			if canonicalHost != "" {
				pr.Out.Host = canonicalHost
			} else {
				pr.Out.Host = origHost
			}

			pr.Out.Header.Del("X-Edge-FP")
			pr.Out.Header.Del("X-Forwarded-For")
			pr.Out.Header.Del("X-Forwarded-Proto")
			pr.Out.Header.Del("X-Forwarded-Host")

			peerIP := extractPeerIP(pr.In.RemoteAddr)
			if peerIP != "" {
				pr.Out.Header.Set("X-Forwarded-For", peerIP)
			}
			pr.Out.Header.Set("X-Forwarded-Proto", "https")

			info, _ := clientHelloFromContext(pr.In.Context())
			fpHash := info.FPHash
			if fpHash == "" {
				fpHash = sha256HexPrefix("missing-clienthello", 16)
			}
			ja4Mismatch, http2Mismatch := evaluateMismatchesWithOptions(pr.In.UserAgent(), pr.In.ProtoMajor, info, opts)

			reqPath := pr.Out.URL.EscapedPath()
			if reqPath == "" {
				reqPath = "/"
			}
			reqMethod := strings.ToUpper(strings.TrimSpace(pr.In.Method))
			reqHost, _, ok := normalizeHostValue(pr.Out.Host)
			if !ok {
				reqHost = strings.ToLower(strings.TrimSpace(pr.Out.Host))
			}

			token, err := signEdgeFP(edgeFPPayload{
				TS:            nowFn().UnixMilli(),
				JA4Mismatch:   ja4Mismatch,
				HTTP2Mismatch: http2Mismatch,
				ASNRisk:       0,
				FPHash:        fpHash,
				Method:        reqMethod,
				Path:          reqPath,
				Host:          reqHost,
				IP:            peerIP,
			}, secret)
			if err == nil {
				pr.Out.Header.Set("X-Edge-FP", token)
			}
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":"upstream unavailable"}`))
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		if len(normalizedAllowed) > 0 && !isAllowedHost(r.Host, normalizedAllowed) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMisdirectedRequest)
			_, _ = w.Write([]byte(`{"error":"host not allowed"}`))
			return
		}
		rp.ServeHTTP(w, r)
	})
}

func parseBoolEnv(name string) bool {
	v := strings.TrimSpace(os.Getenv(name))
	return v == "1" || strings.EqualFold(v, "true")
}

func loadConfigFromEnv() (listenAddr string, upstream *url.URL, cert tls.Certificate, secret []byte, err error) {
	cfg, err := loadEdgeConfigFromEnv()
	if err != nil {
		return "", nil, tls.Certificate{}, nil, err
	}
	return cfg.ListenAddr, cfg.Upstream, cfg.Cert, cfg.Secret, nil
}

func loadEdgeConfigFromEnv() (edgeConfig, error) {
	listenAddr := os.Getenv("LISTEN_ADDR")
	if listenAddr == "" {
		listenAddr = defaultListenAddr
	}
	rawUpstream := os.Getenv("UPSTREAM_URL")
	if rawUpstream == "" {
		rawUpstream = defaultUpstreamURL
	}
	upstream, err := url.Parse(rawUpstream)
	if err != nil || (upstream.Scheme != "http" && upstream.Scheme != "https") || upstream.Host == "" {
		return edgeConfig{}, fmt.Errorf("invalid UPSTREAM_URL %q", rawUpstream)
	}
	certPath := os.Getenv("TLS_CERT_PATH")
	keyPath := os.Getenv("TLS_KEY_PATH")
	if certPath == "" || keyPath == "" {
		return edgeConfig{}, fmt.Errorf("TLS_CERT_PATH and TLS_KEY_PATH are required")
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return edgeConfig{}, fmt.Errorf("failed to load TLS keypair: %w", err)
	}
	secret, err := parseEdgeSecret(os.Getenv("EDGE_FP_SECRET"))
	if err != nil {
		return edgeConfig{}, err
	}
	allowedHosts, err := parseAllowedHosts(os.Getenv("ALLOWED_HOSTS"))
	if err != nil {
		return edgeConfig{}, err
	}
	canonicalHost := ""
	if rawCanonical := os.Getenv("CANONICAL_HOST"); strings.TrimSpace(rawCanonical) != "" {
		norm, _, ok := normalizeHostValue(rawCanonical)
		if !ok {
			return edgeConfig{}, fmt.Errorf("invalid CANONICAL_HOST %q", rawCanonical)
		}
		canonicalHost = norm
	}
	return edgeConfig{
		ListenAddr: listenAddr,
		Upstream:   upstream,
		Cert:       cert,
		Secret:     secret,
		Options: proxyOptions{
			AllowedHosts:  allowedHosts,
			CanonicalHost: canonicalHost,
			AllowHTTP1:    parseBoolEnv("EDGE_ALLOW_HTTP1"),
			RelaxGREASE:   parseBoolEnv("EDGE_RELAX_GREASE"),
		},
	}, nil
}

func newEdgeServer(listenAddr string, upstream *url.URL, cert tls.Certificate, secret []byte, nowFn func() time.Time) (*http.Server, *tls.Config) {
	return newEdgeServerWithOptions(listenAddr, upstream, cert, secret, nowFn, proxyOptions{})
}

func newEdgeServerWithOptions(listenAddr string, upstream *url.URL, cert tls.Certificate, secret []byte, nowFn func() time.Time, opts proxyOptions) (*http.Server, *tls.Config) {
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           newReverseProxyWithOptions(upstream, secret, nowFn, opts),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		ConnContext:       attachClientHelloContext,
	}
	return srv, tlsCfg
}
