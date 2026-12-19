package awgconf

import (
	"strings"
	"testing"

	"warpalive/internal/store"
)

func TestRender(t *testing.T) {
	a := Account{PrivateKey: "PRIV", PeerPublicKey: "PUB", IPv4: "172.16.0.2"}
	p := store.Profile{Proto: store.ProtoAWG, Jc: 6, Jmin: 10, Jmax: 50, I1: "<b 0x01>"}
	got, err := Render(a, p, "8.34.146.39:2408")
	if err != nil {
		t.Fatal(err)
	}
	want := `[Interface]
PrivateKey = PRIV
Address = 172.16.0.2/32
DNS = 1.1.1.1, 1.0.0.1
Jc = 6
Jmin = 10
Jmax = 50
I1 = <b 0x01>

[Peer]
PublicKey = PUB
Endpoint = 8.34.146.39:2408
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
`
	if got != want {
		t.Fatalf("got:\n%s", got)
	}
	p.I1 = ""
	got, _ = Render(a, p, "1.2.3.4:500")
	if strings.Contains(got, "I1") {
		t.Fatal("empty I1 rendered")
	}
	if _, err := Render(a, store.Profile{Proto: store.ProtoMasque}, "x:1"); err == nil {
		t.Fatal("MASQUE rendered as AWG")
	}
}
