// Package socks5 is a minimal SOCKS5 CONNECT client (no auth, remote name
// resolution) and the WARP trace check run through it.
package socks5

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Dialer connects through a SOCKS5 proxy, letting the proxy resolve names.
type Dialer struct {
	Proxy string
}

func (d Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("socks5: network %s unsupported", network)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	var nd net.Dialer
	c, err := nd.DialContext(ctx, "tcp", d.Proxy)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if err := handshake(c, host, port); err != nil {
		c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func handshake(c net.Conn, host string, port int) error {
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	r := bufio.NewReader(c)
	var rep [2]byte
	if _, err := io.ReadFull(r, rep[:]); err != nil {
		return err
	}
	if rep[0] != 5 || rep[1] != 0 {
		return errors.New("socks5: proxy refused no-auth")
	}
	req := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		req = append(req, 1)
		req = append(req, ip.To4()...)
	} else if ip != nil {
		req = append(req, 4)
		req = append(req, ip.To16()...)
	} else {
		if len(host) > 255 {
			return errors.New("socks5: host name too long")
		}
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(req); err != nil {
		return err
	}
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return err
	}
	if head[1] != 0 {
		return fmt.Errorf("socks5: connect failed, code %d", head[1])
	}
	var skip int
	switch head[3] {
	case 1:
		skip = 4
	case 4:
		skip = 16
	case 3:
		l, err := r.ReadByte()
		if err != nil {
			return err
		}
		skip = int(l)
	default:
		return errors.New("socks5: bad reply address type")
	}
	_, err := io.ReadFull(r, make([]byte, skip+2))
	if r.Buffered() > 0 {
		return errors.New("socks5: unexpected data after reply")
	}
	return err
}

// TraceURL answers with key=value lines including warp= and colo=.
const TraceURL = "https://www.cloudflare.com/cdn-cgi/trace"

// Trace is what the check learned.
type Trace struct {
	Warp string
	Colo string
	Loc  string
	IP   string
}

// CheckTrace fetches the trace through the proxy.
func CheckTrace(ctx context.Context, proxy string, timeout time.Duration) (Trace, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tr := &http.Transport{
		DialContext:       Dialer{Proxy: proxy}.DialContext,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
		Proxy:             nil,
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, TraceURL, nil)
	if err != nil {
		return Trace{}, err
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return Trace{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Trace{}, fmt.Errorf("trace: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return Trace{}, err
	}
	var t Trace
	for _, line := range strings.Split(string(body), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "warp":
			t.Warp = v
		case "colo":
			t.Colo = v
		case "loc":
			t.Loc = v
		case "ip":
			t.IP = v
		}
	}
	if t.Warp != "on" && t.Warp != "plus" {
		return t, fmt.Errorf("trace: warp=%q, traffic does not go through WARP", t.Warp)
	}
	return t, nil
}
