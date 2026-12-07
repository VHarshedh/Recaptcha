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
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(remoteAddr)
}

func evaluateMismatches(ua string, protoMajor int, info ClientHelloInfo) (ja4Mismatch bool, http2Mismatch bool) {
	claimsBlinkOrSafari := strings.Contains(ua, "Chrome/") || strings.Contains(ua, "Safari/")
	claimsModernBrowser := claimsBlinkOrSafari || strings.Contains(ua, "Firefox/")

	if !info.Parsed || (claimsBlinkOrSafari && !info.HasGREASE) {
		ja4Mismatch = true
	}
	if claimsModernBrowser && (protoMajor < 2 || !info.Parsed || !info.SupportsH2) {
		http2Mismatch = true
	}
	return ja4Mismatch, http2Mismatch
}

func newReverseProxy(upstream *url.URL, secret []byte, nowFn func() time.Time) *httputil.ReverseProxy {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			origHost := pr.In.Host
			pr.SetURL(upstream)
			pr.Out.Host = origHost

			pr.Out.Header.Del("X-Edge-FP")
			pr.Out.Header.Del("X-Forwarded-For")
			pr.Out.Header.Del("X-Forwarded-Proto")
			pr.Out.Header.Del("X-Forwarded-Host")

			if peerIP := extractPeerIP(pr.In.RemoteAddr); peerIP != "" {
				pr.Out.Header.Set("X-Forwarded-For", peerIP)
			}
			pr.Out.Header.Set("X-Forwarded-Proto", "https")

			info, _ := clientHelloFromContext(pr.In.Context())
			fpHash := info.FPHash
			if fpHash == "" {
				fpHash = sha256HexPrefix("missing-clienthello", 16)
			}
			ja4Mismatch, http2Mismatch := evaluateMismatches(pr.In.UserAgent(), pr.In.ProtoMajor, info)

			token, err := signEdgeFP(edgeFPPayload{
				TS:            nowFn().UnixMilli(),
				JA4Mismatch:   ja4Mismatch,
				HTTP2Mismatch: http2Mismatch,
				ASNRisk:       0,
				FPHash:        fpHash,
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
}

func loadConfigFromEnv() (listenAddr string, upstream *url.URL, cert tls.Certificate, secret []byte, err error) {
	listenAddr = os.Getenv("LISTEN_ADDR")
	if listenAddr == "" {
		listenAddr = defaultListenAddr
	}
	rawUpstream := os.Getenv("UPSTREAM_URL")
	if rawUpstream == "" {
		rawUpstream = defaultUpstreamURL
	}
	upstream, err = url.Parse(rawUpstream)
	if err != nil || (upstream.Scheme != "http" && upstream.Scheme != "https") || upstream.Host == "" {
		return "", nil, tls.Certificate{}, nil, fmt.Errorf("invalid UPSTREAM_URL %q", rawUpstream)
	}
	certPath := os.Getenv("TLS_CERT_PATH")
	keyPath := os.Getenv("TLS_KEY_PATH")
	if certPath == "" || keyPath == "" {
		return "", nil, tls.Certificate{}, nil, fmt.Errorf("TLS_CERT_PATH and TLS_KEY_PATH are required")
	}
	cert, err = tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return "", nil, tls.Certificate{}, nil, fmt.Errorf("failed to load TLS keypair: %w", err)
	}
	secret, err = parseEdgeSecret(os.Getenv("EDGE_FP_SECRET"))
	if err != nil {
		return "", nil, tls.Certificate{}, nil, err
	}
	return listenAddr, upstream, cert, secret, nil
}

func newEdgeServer(listenAddr string, upstream *url.URL, cert tls.Certificate, secret []byte, nowFn func() time.Time) (*http.Server, *tls.Config) {
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           newReverseProxy(upstream, secret, nowFn),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		ConnContext:       attachClientHelloContext,
	}
	return srv, tlsCfg
}

func main() {
	listenAddr, upstream, cert, secret, err := loadConfigFromEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[edge-proxy] startup error: %v\n", err)
		os.Exit(1)
	}

	rawLn, err := net.Listen("tcp", listenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[edge-proxy] listen error: %v\n", err)
		os.Exit(1)
	}

	srv, tlsCfg := newEdgeServer(listenAddr, upstream, cert, secret, time.Now)
	tlsLn := tls.NewListener(newPeekListener(rawLn), tlsCfg)

	fmt.Fprintf(os.Stderr, "[edge-proxy] listening on %s -> %s\n", listenAddr, upstream.String())
	if err := srv.Serve(tlsLn); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "[edge-proxy] server error: %v\n", err)
		os.Exit(1)
	}
}
