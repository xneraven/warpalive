package daemon

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"warpalive/internal/store"
	"warpalive/internal/ws"
)

// fakeWarpscout answers "scan" from $FAKE_DIR/scan-<gen>.json (gen is the
// -gen-i1 value or "default") or target.json for -target scans, and logs
// every call to $FAKE_DIR/calls.
const fakeWarpscout = `#!/bin/sh
echo "$@" >> "$FAKE_DIR/calls"
cmd=$1; shift
case $cmd in
register)
  while [ $# -gt 0 ]; do [ "$1" = -a ] && echo '{}' > "$2"; shift; done ;;
scan)
  conf=; gen=default; targets=
  while [ $# -gt 0 ]; do
    case $1 in -conf) conf=$2;; -gen-i1) gen=$2;; -target) targets=$2;; esac
    shift
  done
  f="$FAKE_DIR/scan-$gen.json"
  [ -n "$targets" ] && f="$FAKE_DIR/target.json"
  if [ ! -f "$f" ]; then echo '{"proto":"awg","total":5,"working_count":0,"working":[]}'; exit 1; fi
  cat "$f"
  [ -n "$conf" ] && printf 'Jc = 6\nJmin = 10\nJmax = 50\nI1 = <b 0x%s>\n' "$gen" > "$conf"
  ;;
find-sni) exit 1 ;;
esac
`

const helResult = `{"proto":"awg","total":3,"working_count":2,"working":[
 {"endpoint":"8.34.70.90:2408","ip":"8.34.70.90","port":2408,"node":"HEL","seen_as":"RU","tun_ping_ms":47},
 {"endpoint":"8.39.204.226:2408","ip":"8.39.204.226","port":2408,"node":"HEL","seen_as":"RU","tun_ping_ms":48}]}`

func newTestDaemon(t *testing.T) (*Daemon, string) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "warpscout")
	if err := os.WriteFile(bin, []byte(fakeWarpscout), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_DIR", dir)
	st, err := store.New(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	d := New(Config{
		Store:  st,
		WS:     &ws.Runner{Bin: bin, Dir: st.Dir},
		Log:    NewLogger(testing.Verbose(), io.Discard),
		Listen: "127.0.0.1", Port: 1,
	})
	if testing.Verbose() {
		d.log.Out = os.Stderr
	}
	return d, dir
}

func calls(t *testing.T, dir string) string {
	b, _ := os.ReadFile(filepath.Join(dir, "calls"))
	return string(b)
}

func TestSearchFindsAndSavesProfile(t *testing.T) {
	d, dir := newTestDaemon(t)
	os.WriteFile(filepath.Join(dir, "scan-default.json"), []byte(helResult), 0o644)
	c := d.search(context.Background())
	if c == nil || c.node != "HEL" || c.addr != "8.34.70.90:2408" {
		t.Fatalf("got %+v", c)
	}
	st, _ := d.cfg.Store.Load()
	if len(st.Profiles) != 1 || st.Profiles[0].I1 != "<b 0xdefault>" || len(st.Endpoints) != 2 {
		t.Fatalf("state %+v", st)
	}
	// The next search takes the pool, with the saved profile's parameters.
	os.WriteFile(filepath.Join(dir, "target.json"), []byte(helResult), 0o644)
	os.Remove(filepath.Join(dir, "scan-default.json"))
	os.Remove(filepath.Join(dir, "calls"))
	if c := d.search(context.Background()); c == nil {
		t.Fatal("pool not used")
	}
	got := calls(t, dir)
	if !strings.Contains(got, "-target 8.34.70.90,8.39.204.226") || !strings.Contains(got, "-i1 <b 0xdefault>") {
		t.Fatalf("calls: %s", got)
	}
	if strings.Count("\n"+got, "\nscan ") != 1 {
		t.Fatalf("expected only the pool check, calls:\n%s", got)
	}
}

func TestSearchLadderOnlyWhenAWGFails(t *testing.T) {
	d, dir := newTestDaemon(t)
	os.WriteFile(filepath.Join(dir, "scan-dns.json"), []byte(helResult), 0o644)
	c := d.search(context.Background())
	if c == nil || c.profile.Origin != "gen-i1 dns" {
		t.Fatalf("got %+v", c)
	}
	got := calls(t, dir)
	if !strings.Contains(got, "-gen-i1 quic") || strings.Contains(got, "-gen-i1 stun") {
		t.Fatalf("ladder should run up to dns and stop, calls:\n%s", got)
	}
}

func TestSoftIgnoreWaitsAndSkipsLadder(t *testing.T) {
	old := store.SoftGrace
	store.SoftGrace = 1500 * time.Millisecond
	defer func() { store.SoftGrace = old }()

	d, dir := newTestDaemon(t)
	os.WriteFile(filepath.Join(dir, "scan-default.json"), []byte(helResult), 0o644)
	d.cfg.Store.Update(func(st *store.State) error { st.Ignore("HEL", true); return nil })

	start := time.Now()
	c := d.search(context.Background())
	if c == nil || c.node != "HEL" {
		t.Fatalf("got %+v", c)
	}
	if time.Since(start) < store.SoftGrace {
		t.Fatalf("soft-ignored node accepted after %s", time.Since(start))
	}
	if got := calls(t, dir); strings.Contains(got, "-gen-i1") {
		t.Fatalf("ladder ran although AmneziaWG works:\n%s", got)
	}
}

func TestHardIgnoreNeverAccepted(t *testing.T) {
	d, dir := newTestDaemon(t)
	os.WriteFile(filepath.Join(dir, "scan-default.json"), []byte(helResult), 0o644)
	d.cfg.Store.Update(func(st *store.State) error { st.Ignore("hel", false); return nil })
	if c := d.search(context.Background()); c != nil {
		t.Fatalf("got %+v", c)
	}
	if got := calls(t, dir); !strings.Contains(got, "-exclude-node HEL") {
		t.Fatalf("hard-ignored node not excluded from the scan:\n%s", got)
	}
}
