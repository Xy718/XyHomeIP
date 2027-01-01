package openvpn

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type tunnelDialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

// localSOCKS5Server exposes an unauthenticated loopback-only (127.0.0.1) SOCKS5 proxy
// backed by an in-memory userspace intranet tunnel (WireGuard netstack or SSH Bastion).
type localSOCKS5Server struct {
	ln        net.Listener
	port      int
	dialFn    tunnelDialContextFunc
	upBytes   atomic.Int64
	downBytes atomic.Int64

	mu      sync.Mutex
	closed  bool
	conns   map[net.Conn]struct{}
	wg      sync.WaitGroup
}

func startLocalSOCKS5Server(dialFn tunnelDialContextFunc) (*localSOCKS5Server, error) {
	if dialFn == nil {
		return nil, errors.New("missing tunnel dial function")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("监听本地隧道桥接端口失败: %w", err)
	}
	tcpAddr, _ := ln.Addr().(*net.TCPAddr)
	if tcpAddr == nil || tcpAddr.Port <= 0 {
		_ = ln.Close()
		return nil, errors.New("分配本地隧道桥接端口失败")
	}
	s := &localSOCKS5Server{
		ln:     ln,
		port:   tcpAddr.Port,
		dialFn: dialFn,
		conns:  map[net.Conn]struct{}{},
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

func (s *localSOCKS5Server) Port() int {
	if s == nil {
		return 0
	}
	return s.port
}

func (s *localSOCKS5Server) Bytes() (up, down int64) {
	if s == nil {
		return 0, 0
	}
	return s.upBytes.Load(), s.downBytes.Load()
}

func (s *localSOCKS5Server) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	_ = s.ln.Close()
	for c := range s.conns {
		_ = c.Close()
	}
	s.conns = map[net.Conn]struct{}{}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *localSOCKS5Server) trackConn(c net.Conn, add bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if add {
		if s.closed {
			return false
		}
		s.conns[c] = struct{}{}
		return true
	}
	delete(s.conns, c)
	return true
}

func (s *localSOCKS5Server) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		if !s.trackConn(c, true) {
			_ = c.Close()
			return
		}
		s.wg.Add(1)
		go func(client net.Conn) {
			defer s.wg.Done()
			defer func() {
				s.trackConn(client, false)
				_ = client.Close()
			}()
			s.serveConn(client)
		}(c)
	}
}

func (s *localSOCKS5Server) serveConn(client net.Conn) {
	_ = client.SetDeadline(time.Now().Add(8 * time.Second))
	var hdr [2]byte
	if _, err := io.ReadFull(client, hdr[:]); err != nil || hdr[0] != 0x05 || hdr[1] == 0 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	hasNoAuth := false
	for _, m := range methods {
		if m == 0x00 {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = client.Write([]byte{0x05, 0xFF})
		return
	}
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var req [4]byte
	if _, err := io.ReadFull(client, req[:]); err != nil || req[0] != 0x05 {
		return
	}
	if req[1] != 0x01 {
		// Only CONNECT (0x01) is supported on the stream bridge
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch req[3] {
	case 0x01:
		var ip4 [4]byte
		if _, err := io.ReadFull(client, ip4[:]); err != nil {
			return
		}
		host = net.IP(ip4[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(client, l[:]); err != nil || l[0] == 0 {
			return
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(client, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04:
		var ip6 [16]byte
		if _, err := io.ReadFull(client, ip6[:]); err != nil {
			return
		}
		host = net.IP(ip6[:]).String()
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(client, portBuf[:]); err != nil {
		return
	}
	dstPort := int(binary.BigEndian.Uint16(portBuf[:]))
	_ = client.SetDeadline(time.Time{})

	targetAddr := net.JoinHostPort(host, strconv.Itoa(dstPort))
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	upstream, err := s.dialFn(ctx, "tcp", targetAddr)
	cancel()
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if !s.trackConn(upstream, true) {
		_ = upstream.Close()
		return
	}
	defer func() {
		s.trackConn(upstream, false)
		_ = upstream.Close()
	}()

	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	var pipeWG sync.WaitGroup
	pipeWG.Add(2)
	go func() {
		defer pipeWG.Done()
		copyCounting(upstream, client, &s.upBytes)
		if tc, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		} else {
			_ = upstream.Close()
		}
	}()
	go func() {
		defer pipeWG.Done()
		copyCounting(client, upstream, &s.downBytes)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		} else {
			_ = client.Close()
		}
	}()
	pipeWG.Wait()
}

func copyCounting(dst io.Writer, src io.Reader, counter *atomic.Int64) {
	buf := make([]byte, 32*1024)
	for {
		nr, rErr := src.Read(buf)
		if nr > 0 {
			nw, wErr := dst.Write(buf[:nr])
			if nw > 0 && counter != nil {
				counter.Add(int64(nw))
			}
			if wErr != nil || nw != nr {
				return
			}
		}
		if rErr != nil {
			return
		}
	}
}
