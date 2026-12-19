package socks5

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// fakeProxy accepts one SOCKS5 CONNECT, records the target and echoes.
func fakeProxy(t *testing.T, gotHost chan<- string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 3)
		io.ReadFull(c, buf)
		c.Write([]byte{5, 0})
		head := make([]byte, 4)
		io.ReadFull(c, head)
		var host string
		switch head[3] {
		case 3:
			l := make([]byte, 1)
			io.ReadFull(c, l)
			h := make([]byte, l[0])
			io.ReadFull(c, h)
			host = string(h)
		case 1:
			h := make([]byte, 4)
			io.ReadFull(c, h)
			host = net.IP(h).String()
		}
		p := make([]byte, 2)
		io.ReadFull(c, p)
		gotHost <- net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p))))
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		io.Copy(c, c)
	}()
	return ln.Addr().String()
}

func TestDialSendsHostname(t *testing.T) {
	got := make(chan string, 1)
	proxy := fakeProxy(t, got)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := Dialer{Proxy: proxy}.DialContext(ctx, "tcp", "www.cloudflare.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if h := <-got; h != "www.cloudflare.com:443" {
		t.Fatalf("proxy saw %q", h)
	}
	c.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo %q %v", buf, err)
	}
}

func TestDialRefused(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.ReadFull(c, make([]byte, 3))
		c.Write([]byte{5, 0})
		io.ReadFull(c, make([]byte, 4+1+11+2))
		c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
	}()
	defer ln.Close()
	_, err := Dialer{Proxy: ln.Addr().String()}.DialContext(context.Background(), "tcp", "example.com:80")
	if err == nil {
		t.Fatal("refusal not reported")
	}
}
