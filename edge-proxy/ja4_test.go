package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func buildTestExt(extType uint16, payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint16(out[0:2], extType)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(payload)))
	copy(out[4:], payload)
	return out
}

func buildTestClientHelloRecord(legacyVer uint16, sni string, ciphers []uint16, supportedVersions []uint16, alpns []string, extraExtIDs []uint16) []byte {
	var body []byte
	ver := make([]byte, 2)
	binary.BigEndian.PutUint16(ver, legacyVer)
	body = append(body, ver...)
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session_id len

	csLen := make([]byte, 2)
	binary.BigEndian.PutUint16(csLen, uint16(len(ciphers)*2))
	body = append(body, csLen...)
	for _, cs := range ciphers {
		buf := make([]byte, 2)
		binary.BigEndian.PutUint16(buf, cs)
		body = append(body, buf...)
	}

	body = append(body, 1, 0) // compression methods: 1 byte [null]

	var exts []byte
	if sni != "" {
		sniPayload := make([]byte, 2+1+2+len(sni))
		binary.BigEndian.PutUint16(sniPayload[0:2], uint16(3+len(sni)))
		sniPayload[2] = 0
		binary.BigEndian.PutUint16(sniPayload[3:5], uint16(len(sni)))
		copy(sniPayload[5:], sni)
		exts = append(exts, buildTestExt(0x0000, sniPayload)...)
	}
	if len(supportedVersions) > 0 {
		svPayload := make([]byte, 1+len(supportedVersions)*2)
		svPayload[0] = byte(len(supportedVersions) * 2)
		for i, v := range supportedVersions {
			binary.BigEndian.PutUint16(svPayload[1+2*i:3+2*i], v)
		}
		exts = append(exts, buildTestExt(0x002b, svPayload)...)
	}
	if len(alpns) > 0 {
		var list []byte
		for _, proto := range alpns {
			list = append(list, byte(len(proto)))
			list = append(list, proto...)
		}
		alpnPayload := make([]byte, 2+len(list))
		binary.BigEndian.PutUint16(alpnPayload[0:2], uint16(len(list)))
		copy(alpnPayload[2:], list)
		exts = append(exts, buildTestExt(0x0010, alpnPayload)...)
	}
	for _, extID := range extraExtIDs {
		exts = append(exts, buildTestExt(extID, nil)...)
	}

	extTotal := make([]byte, 2)
	binary.BigEndian.PutUint16(extTotal, uint16(len(exts)))
	body = append(body, extTotal...)
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	record := make([]byte, 5+len(hs))
	record[0] = 0x16
	binary.BigEndian.PutUint16(record[1:3], 0x0301)
	binary.BigEndian.PutUint16(record[3:5], uint16(len(hs)))
	copy(record[5:], hs)
	return record
}

func TestParseClientHelloChromeVsPythonAndFuzz(t *testing.T) {
	chromeRec := buildTestClientHelloRecord(
		0x0303,
		"app.example",
		[]uint16{0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02f},
		[]uint16{0x6a6a, 0x0304, 0x0303},
		[]string{"h2", "http/1.1"},
		[]uint16{0x0a0a, 0x0033, 0x002d, 0xff01},
	)
	chromeInfo := ParseClientHello(chromeRec)
	if !chromeInfo.Parsed {
		t.Fatalf("expected Chrome ClientHello to parse cleanly")
	}
	if !chromeInfo.HasGREASE || !chromeInfo.SupportsH2 || chromeInfo.TLSVersion != "1.3" {
		t.Fatalf("unexpected Chrome parse result: %+v", chromeInfo)
	}
	if chromeInfo.CipherCount != 4 || chromeInfo.ExtCount != 6 {
		t.Fatalf("expected non-GREASE CipherCount=4 ExtCount=6, got %+v", chromeInfo)
	}
	if !strings.HasPrefix(chromeInfo.JA4, "t13d0406h2_") || len(chromeInfo.FPHash) != 16 {
		t.Fatalf("unexpected Chrome JA4/FPHash: %+v", chromeInfo)
	}

	// Deterministic across repeated runs; swapping GREASE values produces the same normalized JA4.
	chromeDiffGrease := buildTestClientHelloRecord(
		0x0303,
		"app.example",
		[]uint16{0xfafa, 0xc02f, 0x1303, 0x1302, 0x1301},
		[]uint16{0x0303, 0x0304},
		[]string{"h2", "http/1.1"},
		[]uint16{0xdada, 0xff01, 0x002d, 0x0033},
	)
	chromeDiffInfo := ParseClientHello(chromeDiffGrease)
	if chromeDiffInfo.JA4 != chromeInfo.JA4 || chromeDiffInfo.FPHash != chromeInfo.FPHash {
		t.Fatalf("expected identical JA4 despite GREASE/order differences: %s vs %s", chromeDiffInfo.JA4, chromeInfo.JA4)
	}

	pythonRec := buildTestClientHelloRecord(
		0x0303,
		"",
		[]uint16{0xc02f, 0xc030, 0x009c},
		nil,
		[]string{"http/1.1"},
		[]uint16{0x000b, 0x000a},
	)
	pyInfo := ParseClientHello(pythonRec)
	if !pyInfo.Parsed || pyInfo.HasGREASE || pyInfo.SupportsH2 || pyInfo.TLSVersion != "1.2" {
		t.Fatalf("unexpected Python/OpenSSL parse result: %+v", pyInfo)
	}
	if !strings.HasPrefix(pyInfo.JA4, "t12i0303h1_") {
		t.Fatalf("expected HTTP/1.1 Python JA4 prefix, got %s", pyInfo.JA4)
	}

	// Truncated & malformed inputs must never panic and must return Parsed=false.
	fuzzSamples := [][]byte{
		nil,
		{},
		{0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5},
		chromeRec[:5],
		chromeRec[:20],
		chromeRec[:len(chromeRec)-3],
		{0x16, 0x03, 0x01, 0xff, 0xff, 0x01, 0x00, 0x00, 0x26},
	}
	for idx, sample := range fuzzSamples {
		info := ParseClientHello(sample)
		if info.Parsed {
			t.Fatalf("malformed sample %d unexpectedly parsed: %+v", idx, info)
		}
	}
}

func TestPeekConnReplayAndNonTLSFastReturn(t *testing.T) {
	chromeRec := buildTestClientHelloRecord(
		0x0303,
		"app.example",
		[]uint16{0x2a2a, 0x1301, 0xc02f},
		[]uint16{0x0304},
		[]string{"h2"},
		[]uint16{0x0033},
	)
	trailing := []byte("trailing-application-data")

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		_, _ = c2.Write(chromeRec)
		_, _ = c2.Write(trailing)
	}()

	pc := &peekConn{Conn: c1}
	var got []byte
	chunk := make([]byte, 5) // Exercise multi-read boundary like crypto/tls
	wantLen := len(chromeRec) + len(trailing)
	for len(got) < wantLen {
		n, err := pc.Read(chunk)
		got = append(got, chunk[:n]...)
		if err != nil {
			t.Fatalf("unexpected Read error: %v", err)
		}
	}
	expected := append(append([]byte(nil), chromeRec...), trailing...)
	if string(got) != string(expected) {
		t.Fatalf("replayed bytes mismatch: got %d bytes, want %d", len(got), len(expected))
	}
	info := pc.Info()
	if !info.Parsed || !info.HasGREASE || !info.SupportsH2 {
		t.Fatalf("expected parsed Chrome ClientHelloInfo after peek replay, got %+v", info)
	}

	// Guardrail: non-TLS traffic (e.g., plaintext HTTP) replays 5 bytes immediately without waiting 5s.
	nc1, nc2 := net.Pipe()
	defer nc1.Close()
	defer nc2.Close()

	go func() {
		_, _ = nc2.Write([]byte("GET / HTTP/1.1\r\n"))
		// Keep nc2 open intentionally to verify no 5s stall.
	}()
	start := time.Now()
	npc := &peekConn{Conn: nc1}
	head := make([]byte, 5)
	n, err := io.ReadFull(npc, head)
	if err != nil || n != 5 || string(head) != "GET /" {
		t.Fatalf("expected immediate 5-byte non-TLS replay, got %q (err=%v)", string(head[:n]), err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("non-TLS peek stalled too long: %v", elapsed)
	}

	// Guardrail: oversized record (> 16384 - 5) replays 5 header bytes immediately without stalled body read.
	oc1, oc2 := net.Pipe()
	defer oc1.Close()
	defer oc2.Close()
	go func() {
		_, _ = oc2.Write([]byte{0x16, 0x03, 0x01, 0x40, 0x00}) // recordLen = 16384 > 16379
	}()
	startBig := time.Now()
	opc := &peekConn{Conn: oc1}
	bigHead := make([]byte, 5)
	if _, err := io.ReadFull(opc, bigHead); err != nil {
		t.Fatalf("expected 5-byte replay for oversized record header: %v", err)
	}
	if elapsed := time.Since(startBig); elapsed > time.Second {
		t.Fatalf("oversized record peek stalled too long: %v", elapsed)
	}
}

func makeSelfSignedCertForTest(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost", "app.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func verifyWithNodeHeaderCheck(t *testing.T, edgeHeader string, secretHex string, expectValid bool, expectJA4Mismatch bool, expectH2Mismatch bool) {
	t.Helper()
	script := `
const assert = require("node:assert/strict");
const { verifyEdgeFingerprint } = require("./attestation/header_check");
const header = process.argv[1];
const secret = process.argv[2];
const expectValid = process.argv[3] === "true";
const expectJA4 = process.argv[4] === "true";
const expectH2 = process.argv[5] === "true";
const res = verifyEdgeFingerprint({ headers: { "x-edge-fp": header } }, secret);
assert.equal(res.signatureValid, true, "expected valid Go HMAC signature: " + JSON.stringify(res));
assert.equal(res.fresh, true, "expected fresh timestamp: " + JSON.stringify(res));
assert.equal(res.valid, expectValid, "valid flag mismatch: " + JSON.stringify(res));
assert.equal(res.ja4Mismatch, expectJA4, "ja4Mismatch mismatch: " + JSON.stringify(res));
assert.equal(res.http2Mismatch, expectH2, "http2Mismatch mismatch: " + JSON.stringify(res));
assert.equal(/^[0-9a-f]{16}$/.test(res.fpHash), true, "expected 16-hex fpHash, got " + res.fpHash);
`
	cmd := exec.Command(
		"node",
		"-e",
		script,
		edgeHeader,
		secretHex,
		boolStr(expectValid),
		boolStr(expectJA4Mismatch),
		boolStr(expectH2Mismatch),
	)
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Node verifyEdgeFingerprint cross-check failed: %v\noutput: %s", err, string(out))
	}
}

func boolStr(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func TestReverseProxySanitizationSigningAndNodeParity(t *testing.T) {
	secretBytes := make([]byte, 32)
	for i := range secretBytes {
		secretBytes[i] = byte(i + 1)
	}
	var secretHexB strings.Builder
	for _, b := range secretBytes {
		secretHexB.WriteByte("0123456789abcdef"[b>>4])
		secretHexB.WriteByte("0123456789abcdef"[b&0x0f])
	}
	secretHex := secretHexB.String()

	parsedHex, err := parseEdgeSecret(secretHex)
	if err != nil || string(parsedHex) != string(secretBytes) {
		t.Fatalf("hex secret parse failed: %v", err)
	}
	if _, err := parseEdgeSecret("short"); err == nil {
		t.Fatalf("expected invalid EDGE_FP_SECRET length to fail")
	}

	// Capture upstream headers from reverse proxy
	type capturedReq struct {
		Host           string
		XEdgeFP        string
		XForwardedFor  string
		XForwardedProto string
		XForwardedHost string
	}
	captured := make(chan capturedReq, 4)
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured <- capturedReq{
			Host:            r.Host,
			XEdgeFP:         r.Header.Get("X-Edge-FP"),
			XForwardedFor:   r.Header.Get("X-Forwarded-For"),
			XForwardedProto: r.Header.Get("X-Forwarded-Proto"),
			XForwardedHost:  r.Header.Get("X-Forwarded-Host"),
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstreamSrv.Close()
	upstreamURL, _ := url.Parse(upstreamSrv.URL)

	// 1. Plain httptest checks header sanitization + signing + cross-language verification
	proxySrv := httptest.NewServer(newReverseProxy(upstreamURL, secretBytes, time.Now))
	defer proxySrv.Close()

	spoofReq, err := http.NewRequest(http.MethodPost, proxySrv.URL+"/attest", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	spoofReq.Host = "app.example:8443"
	spoofReq.Header.Set("User-Agent", "Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36")
	spoofReq.Header.Set("X-Edge-FP", "forged.header")
	spoofReq.Header.Set("X-Forwarded-For", "198.51.100.99")
	spoofReq.Header.Set("X-Forwarded-Proto", "http")
	spoofReq.Header.Set("X-Forwarded-Host", "evil.example")

	resp, err := http.DefaultClient.Do(spoofReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	gotPlain := <-captured
	if gotPlain.Host != "app.example:8443" {
		t.Fatalf("expected Host preserved, got %q", gotPlain.Host)
	}
	if gotPlain.XForwardedHost != "" {
		t.Fatalf("expected spoofed X-Forwarded-Host stripped, got %q", gotPlain.XForwardedHost)
	}
	if gotPlain.XForwardedProto != "https" {
		t.Fatalf("expected X-Forwarded-Proto=https, got %q", gotPlain.XForwardedProto)
	}
	if gotPlain.XForwardedFor != "127.0.0.1" {
		t.Fatalf("expected real peer X-Forwarded-For=127.0.0.1, got %q", gotPlain.XForwardedFor)
	}
	if gotPlain.XEdgeFP == "" || gotPlain.XEdgeFP == "forged.header" {
		t.Fatalf("expected signed X-Edge-FP replacing spoofed header, got %q", gotPlain.XEdgeFP)
	}
	verifyWithNodeHeaderCheck(t, gotPlain.XEdgeFP, secretHex, false, true, true)
	plainParts := strings.Split(gotPlain.XEdgeFP, ".")
	plainPayloadBytes, err := base64.RawURLEncoding.DecodeString(plainParts[0])
	if err != nil {
		t.Fatalf("failed to decode X-Edge-FP payload: %v", err)
	}
	var gotClaims edgeFPPayload
	if err := json.Unmarshal(plainPayloadBytes, &gotClaims); err != nil {
		t.Fatalf("failed to unmarshal X-Edge-FP payload: %v", err)
	}
	if gotClaims.Method != "POST" || gotClaims.Path != "/attest" || gotClaims.Host != "app.example:8443" || gotClaims.IP != "127.0.0.1" {
		t.Fatalf("unexpected request-binding claims: %+v", gotClaims)
	}

	// 2. Real TLS + HTTP/2 end-to-end proxy test verifying peekConn + ConnContext + ALPN
	cert := makeSelfSignedCertForTest(t)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	edgeSrv, tlsCfg := newEdgeServer(rawLn.Addr().String(), upstreamURL, cert, secretBytes, time.Now)
	tlsLn := tls.NewListener(newPeekListener(rawLn), tlsCfg)
	go func() {
		_ = edgeSrv.Serve(tlsLn)
	}()
	defer edgeSrv.Close()

	// HTTP/2 client claiming Firefox (does not require GREASE, DOES require h2 ALPN -> both mismatches false)
	h2Client := &http.Client{
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}},
		},
	}
	h2Req, _ := http.NewRequest(http.MethodGet, "https://"+rawLn.Addr().String()+"/health", nil)
	h2Req.Host = "app.example"
	h2Req.Header.Set("User-Agent", "Mozilla/5.0 Firefox/130.0")
	h2Resp, err := h2Client.Do(h2Req)
	if err != nil {
		t.Fatalf("HTTPS HTTP/2 client failed: %v", err)
	}
	_ = h2Resp.Body.Close()

	gotH2 := <-captured
	if gotH2.Host != "app.example" {
		t.Fatalf("expected TLS Host preserved, got %q", gotH2.Host)
	}
	verifyWithNodeHeaderCheck(t, gotH2.XEdgeFP, secretHex, true, false, false)

	// TLS client claiming Chrome/130 over Go stdlib TLS (no GREASE) + HTTP/1.1 ALPN -> both mismatches true
	h1Client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}},
			TLSNextProto:    map[string]func(authority string, c *tls.Conn) http.RoundTripper{},
		},
	}
	chromeFakeReq, _ := http.NewRequest(http.MethodGet, "https://"+rawLn.Addr().String()+"/health", nil)
	chromeFakeReq.Header.Set("User-Agent", "Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36")
	chromeFakeResp, err := h1Client.Do(chromeFakeReq)
	if err != nil {
		t.Fatalf("HTTPS HTTP/1.1 client failed: %v", err)
	}
	_ = chromeFakeResp.Body.Close()

	gotChromeFake := <-captured
	verifyWithNodeHeaderCheck(t, gotChromeFake.XEdgeFP, secretHex, false, true, true)

	// Non-browser UA over HTTP/1.1 without GREASE must also fail closed (no --profile bot evasion)
	botH1Req, _ := http.NewRequest(http.MethodGet, "https://"+rawLn.Addr().String()+"/health", nil)
	botH1Req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; AttestationProbe/1.0; +https://example.invalid/bot)")
	botH1Resp, err := h1Client.Do(botH1Req)
	if err != nil {
		t.Fatalf("HTTPS bot HTTP/1.1 client failed: %v", err)
	}
	_ = botH1Resp.Body.Close()
	gotBotH1 := <-captured
	verifyWithNodeHeaderCheck(t, gotBotH1.XEdgeFP, secretHex, false, true, true)

	// Also test clean Chrome GREASE+H2 signature payload verifies with Node's verifyEdgeFingerprint
	chromeInfo := ParseClientHello(buildTestClientHelloRecord(
		0x0303, "app.example",
		[]uint16{0x2a2a, 0x1301, 0xc02f},
		[]uint16{0x6a6a, 0x0304},
		[]string{"h2", "http/1.1"},
		[]uint16{0x0033},
	))
	ja4Bot, h2Bot := evaluateMismatches("Mozilla/5.0 (compatible; AttestationProbe/1.0)", 2, chromeInfo)
	if !ja4Bot || h2Bot {
		t.Fatalf("expected non-browser UA over H2 to flag ja4Mismatch=true http2Mismatch=false, got ja4=%v h2=%v", ja4Bot, h2Bot)
	}
	ja4Mismatch, h2Mismatch := evaluateMismatches("Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36", 2, chromeInfo)
	if ja4Mismatch || h2Mismatch {
		t.Fatalf("expected real Chrome GREASE+h2 to pass mismatch checks, got ja4=%v h2=%v", ja4Mismatch, h2Mismatch)
	}
	cleanToken, err := signEdgeFP(edgeFPPayload{
		TS:            time.Now().UnixMilli(),
		JA4Mismatch:   ja4Mismatch,
		HTTP2Mismatch: h2Mismatch,
		ASNRisk:       0,
		FPHash:        chromeInfo.FPHash,
	}, secretBytes)
	if err != nil {
		t.Fatal(err)
	}
	var decodedPayload edgeFPPayload
	parts := strings.Split(cleanToken, ".")
	if len(parts) != 2 {
		t.Fatalf("expected 2 segments in token: %q", cleanToken)
	}
	rawPayloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(rawPayloadBytes, &decodedPayload) != nil || decodedPayload.FPHash != chromeInfo.FPHash {
		t.Fatalf("failed local sanity check on cleanToken: %v", err)
	}
	verifyWithNodeHeaderCheck(t, cleanToken, secretHex, true, false, false)

	// Missing required env config refuses startup
	oldSecret := os.Getenv("EDGE_FP_SECRET")
	_ = os.Setenv("EDGE_FP_SECRET", "")
	if _, _, _, _, err := loadConfigFromEnv(); err == nil {
		t.Fatalf("expected loadConfigFromEnv to reject missing required env vars")
	}
	_ = os.Setenv("EDGE_FP_SECRET", oldSecret)
}

func TestAllowedHostsAndCanonicalHostPinning(t *testing.T) {
	secretBytes := make([]byte, 32)
	for i := range secretBytes {
		secretBytes[i] = byte(i + 7)
	}
	secretHex := make([]byte, 0, 64)
	for _, b := range secretBytes {
		secretHex = append(secretHex, "0123456789abcdef"[b>>4], "0123456789abcdef"[b&0x0f])
	}

	type seen struct {
		Host    string
		XEdgeFP string
	}
	seenCh := make(chan seen, 4)
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenCh <- seen{Host: r.Host, XEdgeFP: r.Header.Get("X-Edge-FP")}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstreamSrv.Close()
	upstreamURL, _ := url.Parse(upstreamSrv.URL)

	pinnedProxy := httptest.NewServer(newReverseProxyWithOptions(
		upstreamURL,
		secretBytes,
		time.Now,
		proxyOptions{
			AllowedHosts:  []string{"allowed.example", "pinned.example:8443"},
			CanonicalHost: "canonical.example",
		},
	))
	defer pinnedProxy.Close()

	// Disallowed Host must be rejected with 421 before proxying upstream or signing X-Edge-FP.
	badReq, _ := http.NewRequest(http.MethodPost, pinnedProxy.URL+"/attest?foo=bar", strings.NewReader("{}"))
	badReq.Host = "evil.example:8443"
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("expected 421 for disallowed Host, got %d", badResp.StatusCode)
	}
	select {
	case unexpected := <-seenCh:
		t.Fatalf("disallowed Host unexpectedly reached upstream: %+v", unexpected)
	default:
	}

	// Wrong port on port-pinned entry must also be rejected with 421.
	badPortReq, _ := http.NewRequest(http.MethodPost, pinnedProxy.URL+"/attest", strings.NewReader("{}"))
	badPortReq.Host = "pinned.example:9443"
	badPortResp, err := http.DefaultClient.Do(badPortReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badPortResp.Body.Close()
	if badPortResp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("expected 421 for mismatched port on pinned host, got %d", badPortResp.StatusCode)
	}

	// Allowed Host passes allowlist AND gets Host + signed host claim pinned to CANONICAL_HOST.
	goodReq, _ := http.NewRequest(http.MethodGet, pinnedProxy.URL+"?x=1", nil)
	goodReq.Host = "allowed.example:8443"
	goodResp, err := http.DefaultClient.Do(goodReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = goodResp.Body.Close()
	if goodResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for allowed Host, got %d", goodResp.StatusCode)
	}

	got := <-seenCh
	if got.Host != "canonical.example" {
		t.Fatalf("expected upstream Host overwritten by CANONICAL_HOST, got %q", got.Host)
	}
	parts := strings.Split(got.XEdgeFP, ".")
	if len(parts) != 2 {
		t.Fatalf("invalid X-Edge-FP format: %q", got.XEdgeFP)
	}
	rawJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var claims edgeFPPayload
	if err := json.Unmarshal(rawJSON, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Method != "GET" || claims.Path != "/" || claims.Host != "canonical.example" || claims.IP != "127.0.0.1" {
		t.Fatalf("expected path='/' and canonical host binding, got %+v", claims)
	}

	// Cross-check with Node requireRequestBinding: true
	verifyScript := `
const assert = require("node:assert/strict");
const { verifyEdgeFingerprint } = require("./attestation/header_check");
process.env.TRUST_PROXY = "1";
const res = verifyEdgeFingerprint({
  method: "GET",
  url: "/?x=1",
  headers: { host: "canonical.example", "x-forwarded-for": "127.0.0.1", "x-edge-fp": process.argv[1] }
}, process.argv[2], { requireRequestBinding: true });
assert.equal(res.signatureValid, true);
assert.equal(res.ja4Mismatch, true);
assert.equal(res.reason, "ja4_and_http2_mismatch");
`
	cmd := exec.Command("node", "-e", verifyScript, got.XEdgeFP, string(secretHex))
	cmd.Dir = ".."
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Node request-binding parity check failed: %v\noutput: %s", err, string(out))
	}

	// DEP-6: GET /healthz bypasses ALLOWED_HOSTS (200 {"status":"ok"}) without touching upstream.
	healthzReq, _ := http.NewRequest(http.MethodGet, pinnedProxy.URL+"/healthz", nil)
	healthzReq.Host = "127.0.0.1:8443"
	healthzResp, err := http.DefaultClient.Do(healthzReq)
	if err != nil {
		t.Fatal(err)
	}
	healthzBody, _ := io.ReadAll(healthzResp.Body)
	_ = healthzResp.Body.Close()
	if healthzResp.StatusCode != http.StatusOK || string(healthzBody) != `{"status":"ok"}` {
		t.Fatalf("expected 200 {\"status\":\"ok\"} from /healthz under ALLOWED_HOSTS, got %d %q", healthzResp.StatusCode, string(healthzBody))
	}
	select {
	case unexpected := <-seenCh:
		t.Fatalf("/healthz unexpectedly forwarded to upstream: %+v", unexpected)
	default:
	}
}

func TestCorporateProxyFlagsAllowHTTP1AndRelaxGREASE(t *testing.T) {
	chromeGreaseH1 := ParseClientHello(buildTestClientHelloRecord(
		0x0303, "app.example",
		[]uint16{0x2a2a, 0x1301, 0xc02f},
		[]uint16{0x6a6a, 0x0304},
		[]string{"http/1.1"},
		[]uint16{0x0033},
	))
	ja4, h2 := evaluateMismatchesWithOptions(
		"Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36", 1, chromeGreaseH1,
		proxyOptions{AllowHTTP1: true},
	)
	if ja4 || h2 {
		t.Fatalf("expected AllowHTTP1=true to clear http2Mismatch on Chrome GREASE H1, got ja4=%v h2=%v", ja4, h2)
	}

	chromeNoGreaseH2 := ParseClientHello(buildTestClientHelloRecord(
		0x0303, "app.example",
		[]uint16{0x1301, 0xc02f},
		[]uint16{0x0304},
		[]string{"h2", "http/1.1"},
		[]uint16{0x0033},
	))
	ja4Relax, h2Relax := evaluateMismatchesWithOptions(
		"Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36", 2, chromeNoGreaseH2,
		proxyOptions{RelaxGREASE: true},
	)
	if ja4Relax || h2Relax {
		t.Fatalf("expected RelaxGREASE=true to clear ja4Mismatch on no-GREASE H2, got ja4=%v h2=%v", ja4Relax, h2Relax)
	}

	// Non-browser UA must still fail ja4Mismatch even when AllowHTTP1 + RelaxGREASE are enabled.
	botJA4, botH2 := evaluateMismatchesWithOptions(
		"Mozilla/5.0 (compatible; AttestationProbe/1.0)", 1, chromeNoGreaseH2,
		proxyOptions{AllowHTTP1: true, RelaxGREASE: true},
	)
	if !botJA4 || botH2 {
		t.Fatalf("expected non-browser UA to keep ja4Mismatch=true with relaxed options, got ja4=%v h2=%v", botJA4, botH2)
	}

	// End-to-end TLS H1 no-GREASE client behind edge-proxy with EDGE_ALLOW_HTTP1 + EDGE_RELAX_GREASE
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(0xa0 + i)
	}
	capturedFP := make(chan string, 1)
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedFP <- r.Header.Get("X-Edge-FP")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstreamSrv.Close()
	upstreamURL, _ := url.Parse(upstreamSrv.URL)

	cert := makeSelfSignedCertForTest(t)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, tlsCfg := newEdgeServerWithOptions(
		rawLn.Addr().String(), upstreamURL, cert, secret, time.Now,
		proxyOptions{AllowHTTP1: true, RelaxGREASE: true},
	)
	go func() {
		_ = srv.Serve(tls.NewListener(newPeekListener(rawLn), tlsCfg))
	}()
	defer srv.Close()

	h1Client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}},
			TLSNextProto:    map[string]func(string, *tls.Conn) http.RoundTripper{},
		},
	}
	req, _ := http.NewRequest(http.MethodGet, "https://"+rawLn.Addr().String()+"/collector.js", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36")
	resp, err := h1Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	fpHdr := <-capturedFP
	parts := strings.Split(fpHdr, ".")
	rawJSON, _ := base64.RawURLEncoding.DecodeString(parts[0])
	var claims edgeFPPayload
	if err := json.Unmarshal(rawJSON, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.JA4Mismatch || claims.HTTP2Mismatch {
		t.Fatalf("expected AllowHTTP1+RelaxGREASE to sign clean header over H1, got %+v", claims)
	}

	// Healthcheck probe returns 0 against live /healthz when LISTEN_ADDR matches port.
	_, port, _ := net.SplitHostPort(rawLn.Addr().String())
	oldListen := os.Getenv("LISTEN_ADDR")
	_ = os.Setenv("LISTEN_ADDR", "127.0.0.1:"+port)
	if rc := runHealthcheck(); rc != 0 {
		t.Fatalf("expected runHealthcheck() == 0, got %d", rc)
	}
	_ = os.Setenv("LISTEN_ADDR", oldListen)
}
