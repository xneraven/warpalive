// Package daemon keeps a working WARP SOCKS5 proxy on one port: it picks an
// endpoint (saved pool first, then scans), runs "warpscout socks" on it,
// checks it periodically and moves to another endpoint when it stops working.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	"warpalive/internal/socks5"
	"warpalive/internal/store"
	"warpalive/internal/ws"
)

const (
	AccountFile     = "account.json"
	ScanAccountFile = "scan-account.json"
)

// Config of a daemon run.
type Config struct {
	Store  *store.Store
	WS     *ws.Runner
	Log    *Logger
	Listen string
	Port   int
	// NoAWG skips every AmneziaWG phase (for testing the MASQUE fallback).
	NoAWG bool

	HealthInterval time.Duration
	HealthFails    int
}

// Daemon is one connect run.
type Daemon struct {
	cfg      Config
	acct     string
	scanAcct string
	log      *Logger

	mu     sync.Mutex
	status Status
	failed map[string]time.Time

	next *candidate
}

func New(cfg Config) *Daemon {
	if cfg.HealthInterval == 0 {
		cfg.HealthInterval = 30 * time.Second
	}
	if cfg.HealthFails == 0 {
		cfg.HealthFails = 3
	}
	return &Daemon{
		cfg:      cfg,
		acct:     cfg.Store.Path(AccountFile),
		scanAcct: cfg.Store.Path(ScanAccountFile),
		log:      cfg.Log,
		failed:   map[string]time.Time{},
		status: Status{
			PID: os.Getpid(), State: "starting", Listen: cfg.Listen, Port: cfg.Port,
			StateDir: cfg.Store.Dir,
		},
	}
}

func (d *Daemon) proxyAddr() string {
	return net.JoinHostPort(d.cfg.Listen, strconv.Itoa(d.cfg.Port))
}

// candidate is an endpoint a check found working.
type candidate struct {
	profile store.Profile
	key     string
	addr    string
	node    string
	seenAs  string
	ping    float64
	// searchStart is when the search that produced it began; soft ignores
	// count from there.
	searchStart time.Time
}

func (c candidate) String() string {
	node := c.node
	if node == "" {
		node = "?"
	}
	return fmt.Sprintf("%s [%s, node %s]", c.addr, c.profile.Label(), node)
}

// Run works until ctx is cancelled.
func (d *Daemon) Run(ctx context.Context) error {
	lock, err := os.OpenFile(d.cfg.Store.Path("daemon.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("another warpalive connect already uses %s", d.cfg.Store.Dir)
	}
	defer os.Remove(filepath.Join(StatusDir(d.cfg.Store.Dir), statusFile))

	d.update(func(s *Status) { s.State = "starting"; s.Message = "registering WARP accounts" })
	if err := d.ensureAccounts(ctx); err != nil {
		return err
	}

	backoff := time.Minute
	for ctx.Err() == nil {
		c := d.next
		d.next = nil
		if c == nil {
			d.update(func(s *Status) {
				s.State, s.Message = "searching", "looking for a working endpoint"
				s.Endpoint, s.Node, s.Proto, s.Profile, s.ProfileKey = "", "", "", "", ""
			})
			c = d.search(ctx)
		}
		if ctx.Err() != nil {
			break
		}
		if c == nil {
			d.log.Infof("no working endpoint found, next search in %s", backoff)
			d.update(func(s *Status) { s.Message = "nothing found, retry at " + time.Now().Add(backoff).Format("15:04:05") })
			sleep(ctx, backoff)
			backoff = min(backoff*2, 15*time.Minute)
			continue
		}
		backoff = time.Minute
		d.serve(ctx, *c)
	}
	return nil
}

func (d *Daemon) ensureAccounts(ctx context.Context) error {
	wait := 30 * time.Second
	for _, a := range []string{d.acct, d.scanAcct} {
		for {
			if _, err := os.Stat(a); err == nil {
				break
			}
			d.log.Infof("registering WARP account %s", filepath.Base(a))
			err := d.cfg.WS.Register(ctx, a)
			if err == nil {
				store.FixOwner(d.cfg.Store.Dir, a)
				break
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			d.log.Infof("registration failed: %v; retry in %s", err, wait)
			sleep(ctx, wait)
			wait = min(wait*2, 10*time.Minute)
		}
	}
	return nil
}

// --- search ---

// search runs the phases in order and returns the first acceptable endpoint.
// Soft-ignored nodes are held back until SoftGrace has passed since the start.
func (d *Daemon) search(ctx context.Context) *candidate {
	start := time.Now()
	var soft []candidate
	pick := func(cands []candidate) *candidate {
		st, err := d.cfg.Store.Load()
		if err != nil {
			d.log.Infof("state: %v", err)
			return nil
		}
		held, hard := map[string]int{}, map[string]int{}
		defer func() {
			for n, k := range held {
				d.log.Debugf("  held %d endpoint(s) on soft-ignored node %s", k, n)
			}
			for n, k := range hard {
				d.log.Debugf("  skipped %d endpoint(s) on hard-ignored node %s", k, n)
			}
		}()
		for _, c := range cands {
			if d.recentlyFailed(c.addr, 2*time.Minute) {
				d.log.Debugf("  skip %s: failed moments ago", c.addr)
				continue
			}
			switch st.Judge(c.node, start, time.Now()) {
			case store.Accept:
				c.searchStart = start
				return &c
			case store.RejectSoft:
				held[c.node]++
				c.searchStart = start
				soft = append(soft, c)
			case store.RejectHard:
				hard[c.node]++
			}
		}
		return nil
	}
	// The gen-i1 ladder is for obfuscation that does not get through. When
	// AmneziaWG works and only the node is unwanted, it would just pile up
	// profiles that differ in nothing that matters.
	awgWorks := false
	for _, ph := range d.phases(true) {
		if ctx.Err() != nil {
			return nil
		}
		if ph.ladder && awgWorks {
			d.log.Debugf("search: skip %s, AmneziaWG already gets through", ph.name)
			continue
		}
		d.log.Debugf("search: %s", ph.name)
		d.update(func(s *Status) { s.Message = "search: " + ph.name })
		cands := ph.run(ctx)
		if ph.awg && len(cands) > 0 {
			awgWorks = true
		}
		if c := pick(cands); c != nil {
			return c
		}
		if len(soft) > 0 && time.Since(start) >= store.SoftGrace {
			d.log.Infof("only soft-ignored nodes found for %s, accepting %s", store.SoftGrace, soft[0].node)
			return &soft[0]
		}
	}
	if len(soft) > 0 {
		left := store.SoftGrace - time.Since(start)
		d.log.Infof("only soft-ignored nodes work; accepting %s in %s", soft[0].node, left.Round(time.Second))
		d.update(func(s *Status) { s.Message = "only soft-ignored nodes, waiting out the grace period" })
		sleep(ctx, left)
		if ctx.Err() == nil {
			return &soft[0]
		}
	}
	return nil
}

type phase struct {
	name   string
	run    func(context.Context) []candidate
	awg    bool // an AmneziaWG phase
	ladder bool // tries other obfuscation; pointless once AmneziaWG works
}

var genI1Ladder = []string{"quic", "dns", "stun", "sip", "random"}

// phases lists the search steps; withMasque adds the fallback transport.
func (d *Daemon) phases(withMasque bool) []phase {
	var out []phase
	if !d.cfg.NoAWG {
		out = append(out,
			phase{name: "saved AmneziaWG endpoints", awg: true, run: func(ctx context.Context) []candidate {
				return d.checkSaved(ctx, store.ProtoAWG)
			}},
			phase{name: "AmneziaWG scan, default obfuscation", awg: true, run: func(ctx context.Context) []candidate {
				return d.scanNew(ctx, []string{"-p", store.ProtoAWG}, "default")
			}},
		)
		for _, g := range genI1Ladder {
			out = append(out, phase{name: "AmneziaWG scan, -gen-i1 " + g, awg: true, ladder: true, run: func(ctx context.Context) []candidate {
				return d.scanNew(ctx, []string{"-p", store.ProtoAWG, "-gen-i1", g}, "gen-i1 "+g)
			}})
		}
	}
	if withMasque {
		out = append(out,
			phase{name: "saved MASQUE endpoints", run: func(ctx context.Context) []candidate {
				return d.checkSaved(ctx, store.ProtoMasque)
			}},
			phase{name: "MASQUE: find-sni and scan", run: d.scanMasque},
		)
	}
	return out
}

// checkSaved re-tests the pooled endpoints of one protocol with a targeted
// scan per profile and port.
func (d *Daemon) checkSaved(ctx context.Context, proto string) []candidate {
	st, err := d.cfg.Store.Load()
	if err != nil {
		d.log.Infof("state: %v", err)
		return nil
	}
	var out []candidate
	budget := store.PoolCap
	for _, p := range st.ProfilesByProto(proto) {
		key := p.Key()
		byPort := map[int][]string{}
		var ports []int
		for _, e := range st.EndpointsOf(key) {
			if budget == 0 {
				break
			}
			if st.Judge(e.Node, time.Time{}, time.Now()) == store.RejectHard || d.recentlyFailed(e.Addr, 10*time.Minute) {
				continue
			}
			host, port, err := ws.SplitAddr(e.Addr)
			if err != nil {
				continue
			}
			if _, ok := byPort[port]; !ok {
				ports = append(ports, port)
			}
			byPort[port] = append(byPort[port], host)
			budget--
		}
		for _, port := range ports {
			hosts := byPort[port]
			d.log.Debugf("checking %d saved endpoint(s) on port %d with %s", len(hosts), port, p.Label())
			res, err := d.cfg.WS.Scan(ctx, ws.ScanOpts{Profile: p.Args(), Account: d.scanAcct, Targets: hosts, Port: port})
			if err != nil {
				if ctx.Err() == nil {
					d.log.Infof("check of saved endpoints failed: %v", err)
				}
				continue
			}
			out = append(out, d.record(p, key, hosts, port, res)...)
		}
	}
	sortCands(out)
	return out
}

// record writes a targeted scan's outcome to the pool.
func (d *Daemon) record(p store.Profile, key string, hosts []string, port int, res *ws.Result) []candidate {
	now := time.Now()
	ok := map[string]ws.Endpoint{}
	for _, e := range res.Usable() {
		ok[e.Endpoint] = e
	}
	var out []candidate
	err := d.cfg.Store.Update(func(st *store.State) error {
		for _, h := range hosts {
			addr := net.JoinHostPort(h, strconv.Itoa(port))
			if e, good := ok[addr]; good {
				st.MarkOK(key, addr, store.Seen{Node: e.Node, SeenAs: e.SeenAs, PingMs: e.Ping()}, now)
				out = append(out, candidate{profile: p, key: key, addr: addr, node: e.Node, seenAs: e.SeenAs, ping: e.Ping()})
			} else {
				st.MarkFail(key, addr, now)
			}
		}
		return nil
	})
	if err != nil {
		d.log.Infof("state: %v", err)
	}
	d.log.Debugf("  %d of %d answered", len(out), len(hosts))
	return out
}

// scanNew runs a pool scan with the given flags, stores the profile it ran
// with and the endpoints it found.
func (d *Daemon) scanNew(ctx context.Context, args []string, origin string) []candidate {
	st, err := d.cfg.Store.Load()
	if err != nil {
		d.log.Infof("state: %v", err)
		return nil
	}
	conf := d.cfg.Store.Path(fmt.Sprintf(".scan-%d.conf", time.Now().UnixNano()))
	defer os.Remove(conf)
	opts := ws.ScanOpts{Profile: args, Account: d.scanAcct, Conf: conf}
	if args[1] == store.ProtoAWG {
		opts.ExcludeNodes = st.HardIgnore
	}
	res, err := d.cfg.WS.Scan(ctx, opts)
	if err != nil {
		if ctx.Err() == nil {
			d.log.Infof("scan failed: %v", err)
		}
		return nil
	}
	usable := res.Usable()
	d.log.Debugf("  scan: %d working of %d probed", len(usable), res.Total)
	if len(usable) == 0 {
		return nil
	}
	p := store.Profile{Proto: args[1], Origin: origin}
	if p.Proto == store.ProtoMasque {
		p.SNI = args[3]
	} else {
		f, err := os.Open(conf)
		if err != nil {
			d.log.Infof("scan wrote no config: %v", err)
			return nil
		}
		params, err := ws.ParseAWGConf(f)
		f.Close()
		if err != nil {
			d.log.Infof("scan config: %v", err)
			return nil
		}
		p.Jc, p.Jmin, p.Jmax, p.I1 = params.Jc, params.Jmin, params.Jmax, params.I1
	}
	now := time.Now()
	var out []candidate
	var key string
	err = d.cfg.Store.Update(func(st *store.State) error {
		key = st.UpsertProfile(p, now)
		if stored, ok := st.Profile(key); ok {
			p = stored
		}
		for _, e := range usable {
			st.MarkOK(key, e.Endpoint, store.Seen{Node: e.Node, SeenAs: e.SeenAs, PingMs: e.Ping()}, now)
			out = append(out, candidate{profile: p, key: key, addr: e.Endpoint, node: e.Node, seenAs: e.SeenAs, ping: e.Ping()})
		}
		return nil
	})
	if err != nil {
		d.log.Infof("state: %v", err)
	}
	return out
}

func (d *Daemon) scanMasque(ctx context.Context) []candidate {
	sni, err := d.cfg.WS.FindSNI(ctx, d.scanAcct)
	if err != nil {
		if ctx.Err() == nil {
			d.log.Infof("MASQUE: %v", err)
		}
		return nil
	}
	d.log.Infof("MASQUE: SNI %s gets through", sni)
	return d.scanNew(ctx, []string{"-p", store.ProtoMasque, "-masque-sni", sni}, "find-sni")
}

func sortCands(cs []candidate) {
	sort.SliceStable(cs, func(i, j int) bool {
		a, b := cs[i].ping, cs[j].ping
		if a == 0 {
			return false
		}
		return b == 0 || a < b
	})
}

func (d *Daemon) recentlyFailed(addr string, within time.Duration) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	t, ok := d.failed[addr]
	return ok && time.Since(t) < within
}

func (d *Daemon) noteFailure(c candidate) {
	d.mu.Lock()
	d.failed[c.addr] = time.Now()
	d.mu.Unlock()
	_ = d.cfg.Store.Update(func(st *store.State) error {
		st.MarkFail(c.key, c.addr, time.Now())
		return nil
	})
}

// --- serving ---

func (d *Daemon) serve(ctx context.Context, c candidate) {
	if !d.waitPortFree(ctx) {
		return
	}
	d.log.Infof("starting proxy on %s via %s", d.proxyAddr(), c)
	d.update(func(s *Status) {
		s.State, s.Message = "connecting", ""
		s.Endpoint, s.Node, s.Proto, s.Profile, s.ProfileKey = c.addr, c.node, c.profile.Proto, c.profile.Label(), c.key
	})
	sx, err := d.cfg.WS.StartSocks(ws.SocksOpts{
		Profile: c.profile.Args(), Account: d.acct, Endpoint: c.addr, Listen: d.cfg.Listen, Port: d.cfg.Port,
	})
	if err != nil {
		d.log.Infof("cannot start warpscout socks: %v", err)
		sleep(ctx, 10*time.Second)
		return
	}
	defer sx.Stop()

	if !d.waitPortOpen(ctx, sx.Done(), 30*time.Second) {
		if ctx.Err() == nil {
			d.log.Infof("%s did not come up: %s", c.addr, sx.ExitReason())
			d.noteFailure(c)
		}
		return
	}
	tr, err := d.trace(ctx, 2)
	if err != nil {
		if ctx.Err() == nil {
			d.log.Infof("%s: tunnel is up but passes no traffic: %v", c.addr, err)
			d.noteFailure(c)
		}
		return
	}
	if v := d.judge(tr.Colo, c.searchStart); v != store.Accept {
		d.log.Infof("%s exits through node %s, which is ignored; trying another", c.addr, tr.Colo)
		d.noteFailure(c)
		return
	}
	now := time.Now()
	c.node = tr.Colo
	_ = d.cfg.Store.Update(func(st *store.State) error {
		st.MarkOK(c.key, c.addr, store.Seen{Node: tr.Colo}, now)
		return nil
	})
	d.log.Infof("connected: socks5h://%s -> %s (node %s, exit %s)", d.proxyAddr(), c.addr, tr.Colo, tr.Loc)
	d.update(func(s *Status) {
		s.State, s.Node, s.ExitLoc, s.Since = "connected", tr.Colo, tr.Loc, now
		s.LastCheck, s.LastCheckOK, s.Message = now, true, ""
	})

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	switchTo := make(chan candidate, 1)
	go d.background(sctx, c, switchTo)

	tick := time.NewTicker(d.cfg.HealthInterval)
	defer tick.Stop()
	fails := 0
	lastSaved := now
	for {
		select {
		case <-ctx.Done():
			return
		case <-sx.Done():
			d.log.Infof("warpscout socks on %s stopped: %s", c.addr, sx.ExitReason())
			d.noteFailure(c)
			return
		case nc := <-switchTo:
			d.log.Infof("switching from %s to %s", c, nc)
			d.next = &nc
			return
		case <-tick.C:
			tr, err := d.trace(ctx, 1)
			now := time.Now()
			if err == nil && d.judge(tr.Colo, c.searchStart) == store.RejectHard {
				d.log.Infof("node %s is now hard-ignored, leaving %s", tr.Colo, c.addr)
				d.noteFailure(c)
				return
			}
			if err != nil {
				fails++
				d.log.Infof("health check %d/%d failed on %s: %v", fails, d.cfg.HealthFails, c.addr, err)
				d.update(func(s *Status) { s.LastCheck, s.LastCheckOK = now, false })
				if fails >= d.cfg.HealthFails {
					d.log.Infof("%s stopped working, looking for another endpoint", c.addr)
					d.noteFailure(c)
					return
				}
				continue
			}
			if fails > 0 {
				d.log.Infof("health check passes again on %s", c.addr)
			}
			fails = 0
			d.log.Debugf("health ok: node %s", tr.Colo)
			d.update(func(s *Status) { s.LastCheck, s.LastCheckOK, s.Node, s.ExitLoc = now, true, tr.Colo, tr.Loc })
			if now.Sub(lastSaved) >= 5*time.Minute {
				lastSaved = now
				_ = d.cfg.Store.Update(func(st *store.State) error {
					st.MarkOK(c.key, c.addr, store.Seen{Node: tr.Colo}, now)
					return nil
				})
			}
		}
	}
}

// background keeps the pool stocked and, while on a fallback (MASQUE or a
// soft-ignored node), looks for something better and asks for a switch.
func (d *Daemon) background(ctx context.Context, cur candidate, switchTo chan<- candidate) {
	const every = 30 * time.Minute
	lastImprove := time.Now()
	var lastRefill time.Time
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		st, err := d.cfg.Store.Load()
		if err != nil {
			continue
		}
		onFallback := cur.profile.Proto == store.ProtoMasque || containsNode(st.SoftIgnore, cur.node)
		switch {
		case onFallback && !d.cfg.NoAWG && time.Since(lastImprove) >= every:
			lastImprove = time.Now()
			d.log.Debugf("background: looking for a better endpoint than %s", cur)
			for _, ph := range d.phases(false)[:2] {
				for _, c := range ph.run(ctx) {
					if ctx.Err() != nil {
						return
					}
					if c.addr == cur.addr {
						continue
					}
					// searchStart = now: soft-ignored nodes do not count as better.
					if st.Judge(c.node, time.Now(), time.Now()) == store.Accept {
						c.searchStart = time.Now()
						select {
						case switchTo <- c:
						default:
						}
						return
					}
				}
			}
		case !d.cfg.NoAWG && st.HealthyCount(store.ProtoAWG) < 5 && time.Since(lastRefill) >= every:
			lastRefill = time.Now()
			args := []string{"-p", store.ProtoAWG}
			origin := "default"
			if cur.profile.Proto == store.ProtoAWG {
				args, origin = cur.profile.Args(), cur.profile.Origin
			}
			d.log.Debugf("background: pool is low, scanning for more endpoints")
			n := len(d.scanNew(ctx, args, origin))
			d.log.Debugf("background: %d endpoint(s) added", n)
		}
	}
}

func containsNode(list []string, n string) bool {
	for _, x := range list {
		if x == store.NormNode(n) {
			return true
		}
	}
	return false
}

func (d *Daemon) judge(node string, searchStart time.Time) store.Verdict {
	st, err := d.cfg.Store.Load()
	if err != nil {
		return store.Accept
	}
	return st.Judge(node, searchStart, time.Now())
}

func (d *Daemon) trace(ctx context.Context, attempts int) (socks5.Trace, error) {
	var tr socks5.Trace
	var err error
	for i := 0; i < attempts; i++ {
		tr, err = socks5.CheckTrace(ctx, d.proxyAddr(), 15*time.Second)
		if err == nil || ctx.Err() != nil {
			return tr, err
		}
		sleep(ctx, 2*time.Second)
	}
	return tr, err
}

func (d *Daemon) waitPortOpen(ctx context.Context, exited <-chan struct{}, limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return false
		case <-exited:
			return false
		case <-time.After(300 * time.Millisecond):
		}
		c, err := net.DialTimeout("tcp", d.proxyAddr(), time.Second)
		if err == nil {
			c.Close()
			return true
		}
	}
	return false
}

func (d *Daemon) waitPortFree(ctx context.Context) bool {
	warned := false
	for ctx.Err() == nil {
		l, err := net.Listen("tcp", d.proxyAddr())
		if err == nil {
			l.Close()
			return true
		}
		if !warned {
			d.log.Infof("port %s is busy (%v), waiting", d.proxyAddr(), err)
			d.update(func(s *Status) { s.Message = "port busy" })
			warned = true
		}
		sleep(ctx, 5*time.Second)
	}
	return false
}

// update changes the published status.
func (d *Daemon) update(fn func(*Status)) {
	d.mu.Lock()
	fn(&d.status)
	s := d.status
	d.mu.Unlock()
	if st, err := d.cfg.Store.Load(); err == nil {
		s.PoolAWG = st.HealthyCount(store.ProtoAWG)
		s.PoolMasque = st.HealthyCount(store.ProtoMasque)
	}
	if err := writeStatus(StatusDir(d.cfg.Store.Dir), s); err != nil && !errors.Is(err, os.ErrNotExist) {
		d.log.Debugf("status: %v", err)
	}
}

func sleep(ctx context.Context, dur time.Duration) {
	if dur <= 0 {
		return
	}
	t := time.NewTimer(dur)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
