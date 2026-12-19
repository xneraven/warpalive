package ws

import (
	"strings"
	"testing"
)

func TestParseAWGConf(t *testing.T) {
	conf := `[Interface]
PrivateKey = x
Address = 172.16.0.2/32
Jc = 6
Jmin = 10
Jmax = 50
I1 = <r 2><b 0x8580>

[Peer]
Endpoint = 8.34.146.39:2408
`
	p, err := ParseAWGConf(strings.NewReader(conf))
	if err != nil {
		t.Fatal(err)
	}
	if p.Jc != 6 || p.Jmin != 10 || p.Jmax != 50 || p.I1 != "<r 2><b 0x8580>" {
		t.Fatalf("%+v", p)
	}
	if _, err := ParseAWGConf(strings.NewReader("[Interface]\nPrivateKey = x\n")); err == nil {
		t.Fatal("no error on a plain WireGuard config")
	}
}

func TestSplitAddr(t *testing.T) {
	h, p, err := SplitAddr("162.159.198.1:443")
	if err != nil || h != "162.159.198.1" || p != 443 {
		t.Fatal(h, p, err)
	}
	h, p, err = SplitAddr("[2606:4700:103::1]:8443")
	if err != nil || h != "2606:4700:103::1" || p != 8443 {
		t.Fatal(h, p, err)
	}
	for _, bad := range []string{"1.2.3.4", "1.2.3.4:0", "1.2.3.4:x"} {
		if _, _, err := SplitAddr(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestUsable(t *testing.T) {
	half, none := 60.0, 0.0
	r := Result{Working: []Endpoint{
		{Endpoint: "a:1", LossPct: &none},
		{Endpoint: "b:1", LossPct: &half},
		{Endpoint: "c:1", Torn: true},
		{Endpoint: "d:1"},
	}}
	var got []string
	for _, e := range r.Usable() {
		got = append(got, e.Endpoint)
	}
	if strings.Join(got, ",") != "a:1,d:1" {
		t.Fatal(got)
	}
}

func TestEnvStripsProxy(t *testing.T) {
	t.Setenv("https_proxy", "http://localhost:8118")
	t.Setenv("HTTP_PROXY", "http://localhost:8118")
	for _, kv := range (&Runner{}).env() {
		if strings.HasPrefix(strings.ToLower(kv), "https_proxy=") || strings.HasPrefix(strings.ToLower(kv), "http_proxy=") {
			t.Fatalf("%s passed through", kv)
		}
	}
	found := false
	for _, kv := range (&Runner{KeepProxyEnv: true}).env() {
		if strings.HasPrefix(kv, "https_proxy=") {
			found = true
		}
	}
	if !found {
		t.Fatal("KeepProxyEnv dropped the proxy")
	}
}

func TestLineWriterFiltersProgress(t *testing.T) {
	var lines []string
	w := &lineWriter{fn: func(l string) { lines = append(lines, l) }}
	w.Write([]byte("  3/12\nPhase 1: probing\n╭──╮\n│ x │\npartial"))
	w.Write([]byte(" line\n"))
	if strings.Join(lines, "|") != "Phase 1: probing|partial line" {
		t.Fatalf("%q", lines)
	}
}
