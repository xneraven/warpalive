package store

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func awg(i1 string) Profile { return Profile{Proto: ProtoAWG, Jc: 6, Jmin: 10, Jmax: 50, I1: i1} }

func TestUpsertProfileDedups(t *testing.T) {
	st := &State{}
	k1 := st.UpsertProfile(awg("<b 0x01>"), t0)
	k2 := st.UpsertProfile(awg("<b 0x01>"), t0.Add(time.Hour))
	k3 := st.UpsertProfile(awg("<b 0x02>"), t0)
	if k1 != k2 || k1 == k3 || len(st.Profiles) != 2 {
		t.Fatalf("keys %q %q %q, %d profiles", k1, k2, k3, len(st.Profiles))
	}
	m := Profile{Proto: ProtoMasque, SNI: "www.apple.com"}
	if st.UpsertProfile(m, t0) == k1 {
		t.Fatal("masque key collides with awg")
	}
}

func TestProfileArgs(t *testing.T) {
	got := fmt.Sprint(awg("").Args())
	if got != "[-p awg -jc 6 -jmin 10 -jmax 50 -i1 none]" {
		t.Fatal(got)
	}
	got = fmt.Sprint(Profile{Proto: ProtoMasque, SNI: "x.y"}.Args())
	if got != "[-p masque-h2 -masque-sni x.y]" {
		t.Fatal(got)
	}
}

func TestMarkAndOrder(t *testing.T) {
	st := &State{}
	k := st.UpsertProfile(awg(""), t0)
	st.MarkOK(k, "1.1.1.1:2408", Seen{Node: "HEL", PingMs: 50}, t0)
	st.MarkOK(k, "2.2.2.2:2408", Seen{Node: "FRA", PingMs: 30}, t0.Add(time.Minute))
	st.MarkOK(k, "3.3.3.3:2408", Seen{Node: "DME", PingMs: 10}, t0.Add(2*time.Minute))
	st.MarkFail(k, "3.3.3.3:2408", t0.Add(3*time.Minute))
	es := st.EndpointsOf(k)
	if es[0].Addr != "2.2.2.2:2408" || es[2].Addr != "3.3.3.3:2408" {
		t.Fatalf("order %v", es)
	}
	if es[2].Healthy() || es[2].Fails != 1 {
		t.Fatalf("failed endpoint: %+v", es[2])
	}
	if st.HealthyCount(ProtoAWG) != 2 {
		t.Fatal(st.HealthyCount(ProtoAWG))
	}
	p, _ := st.Profile(k)
	if !p.LastOK.Equal(t0.Add(2 * time.Minute)) {
		t.Fatal("profile LastOK not bumped")
	}
}

func TestPoolCap(t *testing.T) {
	st := &State{}
	k := st.UpsertProfile(awg(""), t0)
	for i := 0; i < PoolCap+10; i++ {
		st.MarkOK(k, fmt.Sprintf("10.0.0.%d:2408", i), Seen{}, t0.Add(time.Duration(i)*time.Second))
	}
	es := st.EndpointsOf(k)
	if len(es) != PoolCap {
		t.Fatalf("%d endpoints", len(es))
	}
	if _, ok := st.Endpoint(k, "10.0.0.0:2408"); ok {
		t.Fatal("oldest endpoint kept")
	}
	if _, ok := st.Endpoint(k, fmt.Sprintf("10.0.0.%d:2408", PoolCap+9)); !ok {
		t.Fatal("newest endpoint dropped")
	}
}

func TestForgetStale(t *testing.T) {
	st := &State{}
	k := st.UpsertProfile(awg(""), t0)
	k2 := st.UpsertProfile(awg("<b 0x02>"), t0)
	st.MarkOK(k, "old-dead:1", Seen{}, t0)
	st.MarkFail(k, "old-dead:1", t0.Add(40*24*time.Hour))
	st.MarkOK(k, "recent-dead:1", Seen{}, t0.Add(30*24*time.Hour))
	st.MarkFail(k, "recent-dead:1", t0.Add(40*24*time.Hour))
	st.MarkOK(k, "old-alive:1", Seen{}, t0) // never failed since
	st.MarkOK(k2, "only:1", Seen{}, t0)
	st.MarkFail(k2, "only:1", t0.Add(40*24*time.Hour))

	n := st.ForgetStale(30*24*time.Hour, t0.Add(41*24*time.Hour))
	if n != 2 {
		t.Fatalf("forgot %d", n)
	}
	for _, a := range []string{"recent-dead:1", "old-alive:1"} {
		if _, ok := st.Endpoint(k, a); !ok {
			t.Fatalf("%s dropped", a)
		}
	}
	if _, ok := st.Profile(k2); ok {
		t.Fatal("empty profile kept")
	}
	if st.ForgetAll() != 2 || len(st.Profiles) != 0 {
		t.Fatal("ForgetAll")
	}
}

func TestJudge(t *testing.T) {
	st := &State{}
	st.Ignore("dme", false)
	st.Ignore("hel", true)
	st.Ignore("fra", false)
	st.Ignore("FRA", true) // moves to soft
	cases := []struct {
		node    string
		elapsed time.Duration
		want    Verdict
	}{
		{"DME", 0, RejectHard},
		{"DME", time.Hour, RejectHard},
		{"HEL", time.Minute, RejectSoft},
		{"hel", SoftGrace, Accept},
		{"FRA", 0, RejectSoft},
		{"ARN", 0, Accept},
		{"", 0, Accept},
	}
	for _, c := range cases {
		if got := st.Judge(c.node, t0, t0.Add(c.elapsed)); got != c.want {
			t.Errorf("Judge(%s, +%s) = %v, want %v", c.node, c.elapsed, got, c.want)
		}
	}
	if !st.Unignore("dme") || st.Unignore("dme") {
		t.Fatal("Unignore")
	}
}

func TestStoreConcurrentUpdates(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			err := s.Update(func(st *State) error {
				k := st.UpsertProfile(awg(""), t0)
				st.MarkOK(k, fmt.Sprintf("10.0.0.%d:1", i), Seen{}, t0)
				return nil
			})
			if err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	st, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Endpoints) != 20 || len(st.Profiles) != 1 {
		t.Fatalf("%d endpoints, %d profiles", len(st.Endpoints), len(st.Profiles))
	}
}
