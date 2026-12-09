package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"
)

func runHealthcheck() int {
	listenAddr := os.Getenv("LISTEN_ADDR")
	if listenAddr == "" {
		listenAddr = defaultListenAddr
	}
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil || port == "" {
		return 1
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := client.Get("https://" + net.JoinHostPort("127.0.0.1", port) + "/healthz")
	if err != nil {
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--healthcheck" {
		os.Exit(runHealthcheck())
	}
	cfg, err := loadEdgeConfigFromEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[edge-proxy] startup error: %v\n", err)
		os.Exit(1)
	}

	rawLn, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[edge-proxy] listen error: %v\n", err)
		os.Exit(1)
	}

	srv, tlsCfg := newEdgeServerWithOptions(cfg.ListenAddr, cfg.Upstream, cfg.Cert, cfg.Secret, time.Now, cfg.Options)
	tlsLn := tls.NewListener(newPeekListener(rawLn), tlsCfg)

	fmt.Fprintf(os.Stderr, "[edge-proxy] listening on %s -> %s\n", cfg.ListenAddr, cfg.Upstream.String())
	if err := srv.Serve(tlsLn); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "[edge-proxy] server error: %v\n", err)
		os.Exit(1)
	}
}
