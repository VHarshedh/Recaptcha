package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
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
