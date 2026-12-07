package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"
)

const (
	maxTLSRecordBytes       = 16 * 1024
	tlsRecordHeaderLen      = 5
	maxClientHelloBodyBytes = maxTLSRecordBytes - tlsRecordHeaderLen
	peekReadTimeout         = 5 * time.Second
)

type clientHelloCtxKey struct{}

// peekListener wraps a net.Listener so each accepted socket inspects its
// initial TLS ClientHello record before crypto/tls consumes it.
type peekListener struct {
	net.Listener
}

func newPeekListener(inner net.Listener) *peekListener {
	return &peekListener{Listener: inner}
}

func (l *peekListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &peekConn{Conn: c}, nil
}

type peekConn struct {
	net.Conn
	once    sync.Once
	mu      sync.Mutex
	buf     []byte
	offset  int
	peekErr error
	info    ClientHelloInfo
}

func (pc *peekConn) initPeek() {
	info := fallbackClientHelloInfo()
	_ = pc.Conn.SetReadDeadline(time.Now().Add(peekReadTimeout))
	defer func() {
		_ = pc.Conn.SetReadDeadline(time.Time{})
		pc.mu.Lock()
		pc.info = info
		pc.mu.Unlock()
	}()

	var hdr [tlsRecordHeaderLen]byte
	hdrN, hdrErr := io.ReadFull(pc.Conn, hdr[:])
	if hdrErr != nil {
		if hdrN > 0 {
			pc.buf = append([]byte(nil), hdr[:hdrN]...)
		}
		pc.peekErr = hdrErr
		return
	}

	recordLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if hdr[0] != 0x16 || recordLen <= 0 || recordLen > maxClientHelloBodyBytes {
		// Replay the 5 bytes immediately so non-TLS or oversized traffic does not stall.
		pc.buf = append([]byte(nil), hdr[:]...)
		return
	}

	body := make([]byte, recordLen)
	bodyN, bodyErr := io.ReadFull(pc.Conn, body)

	record := make([]byte, tlsRecordHeaderLen+bodyN)
	copy(record[:tlsRecordHeaderLen], hdr[:])
	copy(record[tlsRecordHeaderLen:], body[:bodyN])
	pc.buf = record

	if bodyErr != nil {
		pc.peekErr = bodyErr
		return
	}
	info = ParseClientHello(record)
}

func (pc *peekConn) Read(p []byte) (int, error) {
	pc.once.Do(pc.initPeek)
	if pc.offset < len(pc.buf) {
		n := copy(p, pc.buf[pc.offset:])
		pc.offset += n
		if pc.offset == len(pc.buf) {
			pc.buf = nil
		}
		return n, nil
	}
	if pc.peekErr != nil {
		err := pc.peekErr
		pc.peekErr = nil
		return 0, err
	}
	return pc.Conn.Read(p)
}

func (pc *peekConn) Info() ClientHelloInfo {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.info.FPHash == "" {
		return fallbackClientHelloInfo()
	}
	return pc.info
}

// attachClientHelloContext stores the underlying peekConn on the request context
// via http.Server.ConnContext.
func attachClientHelloContext(ctx context.Context, c net.Conn) context.Context {
	if netConner, ok := c.(interface{ NetConn() net.Conn }); ok {
		c = netConner.NetConn()
	}
	if pc, ok := c.(*peekConn); ok {
		return context.WithValue(ctx, clientHelloCtxKey{}, pc)
	}
	return ctx
}

func clientHelloFromContext(ctx context.Context) (ClientHelloInfo, bool) {
	if ctx == nil {
		return fallbackClientHelloInfo(), false
	}
	if pc, ok := ctx.Value(clientHelloCtxKey{}).(*peekConn); ok && pc != nil {
		return pc.Info(), true
	}
	return fallbackClientHelloInfo(), false
}
