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
