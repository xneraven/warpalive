// Command warpalive keeps a working SOCKS5 proxy over Cloudflare WARP on one
// port, using warpscout to find endpoints that get through.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"warpalive/internal/awgconf"
	"warpalive/internal/daemon"
	"warpalive/internal/setup"
	"warpalive/internal/store"
	"warpalive/internal/ws"
)

var version = "dev"

const (
	defaultPort   = 41080
	defaultListen = "127.0.0.1"
	systemState   = "/var/lib/warpalive"
)

const usage = `warpalive - a SOCKS5 proxy over Cloudflare WARP that keeps itself working

Usage: warpalive <command> [flags]

Commands:
  setup [--yes] [-p PORT]      install warpscout (asks first), warpalive and the systemd unit
  connect [-p PORT] [-d] [-v]  run the proxy: find an endpoint, keep it checked, switch when it dies
  status [--json]              state of the running proxy
  config                       AmneziaWG config of the current endpoint (usque JSON for MASQUE)
  list                         saved endpoints
  test IP:PORT                 check one endpoint; fails if it works but lands on a hard-ignored node
  ignore [NODE...] [--soft]    ignore edge nodes (IATA codes, e.g. DME); no NODE lists them
  unignore NODE...             stop ignoring nodes
  forget --stale 30d | --all   drop endpoints that have not worked for that long, or everything
  version

Common flags: -v (verbose), --state-dir DIR, --keep-proxy-env
Hard ignore: the node is never used. Soft ignore: used only after 3 minutes of search find nothing else.
`

func main() {
	cmd, args := splitCommand(os.Args[1:])
	if cmd == "" {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch cmd {
	case "setup":
		err = cmdSetup(args)
	case "connect", "run":
		err = cmdConnect(args)
	case "status":
		err = cmdStatus(args)
	case "config":
		err = cmdConfig(args)
	case "list", "ls":
		err = cmdList(args)
	case "test":
		err = cmdTest(args)
	case "ignore":
		err = cmdIgnore(args)
	case "unignore":
		err = cmdUnignore(args)
	case "forget":
		err = cmdForget(args)
	case "version", "--version", "-version":
		fmt.Println(version)
	case "help", "-h", "--help", "-help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		var ex exitErr
		if errors.As(err, &ex) {
			fmt.Fprintln(os.Stderr, "warpalive:", ex.msg)
			os.Exit(ex.code)
		}
		fmt.Fprintln(os.Stderr, "warpalive:", err)
		os.Exit(1)
	}
}

// splitCommand finds the command and moves common flags given before it
// ("warpalive --state-dir X status") behind it, where the command parses them.
func splitCommand(argv []string) (string, []string) {
	var before []string
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if !strings.HasPrefix(a, "-") || a == "-h" || a == "--help" || a == "-help" || a == "--version" || a == "-version" {
			return a, append(append([]string{}, argv[i+1:]...), before...)
		}
		before = append(before, a)
		name := strings.TrimLeft(a, "-")
		if name == "state-dir" && i+1 < len(argv) {
			i++
			before = append(before, argv[i])
		}
	}
	return "", nil
}

type exitErr struct {
	code int
	msg  string
}

func (e exitErr) Error() string { return e.msg }

// common holds flags every command takes.
type common struct {
	verbose      bool
	stateDir     string
	keepProxyEnv bool
}

func newFlags(name string, c *common) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.BoolVar(&c.verbose, "v", false, "verbose: print progress")
	fs.StringVar(&c.stateDir, "state-dir", "", "state directory")
	fs.BoolVar(&c.keepProxyEnv, "keep-proxy-env", false, "pass http(s)_proxy/all_proxy to warpscout")
	return fs
}

// parse lets flags and positional arguments mix.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func (c common) resolveStateDir() string {
	if c.stateDir != "" {
		return c.stateDir
	}
	if d := os.Getenv("STATE_DIRECTORY"); d != "" {
		return d
	}
	if _, err := os.Lstat(systemState); err == nil || os.Geteuid() == 0 {
		return systemState
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".local", "state", "warpalive")
	}
	return systemState
}

func (c common) store() (*store.Store, error) {
	dir := c.resolveStateDir()
	st, err := store.New(dir)
	if err != nil {
		return nil, permHint(err)
	}
	if _, err := st.Load(); err != nil {
		return nil, permHint(err)
	}
	return st, nil
}

func permHint(err error) error {
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("%v (the service keeps its state root-only: run with sudo)", err)
	}
	return err
}

func (c common) runner(dir string, log *daemon.Logger) (*ws.Runner, error) {
	bin, err := ws.Find()
	if err != nil {
		return nil, err
	}
	r := &ws.Runner{Bin: bin, Dir: dir, KeepProxyEnv: c.keepProxyEnv}
	if err := r.Check(context.Background()); err != nil {
		return nil, fmt.Errorf("%v\nupdate it: sudo warpalive setup (offers the latest release)", err)
	}
	if log != nil {
		r.Debug = log.Debugf
	}
	return r, nil
}

func (c common) statusDirs() []string {
	var dirs []string
	if d := os.Getenv("RUNTIME_DIRECTORY"); d != "" {
		dirs = append(dirs, d)
	}
	return append(dirs, daemon.SystemRunDir, c.resolveStateDir())
}

// --- setup ---

func cmdSetup(args []string) error {
	var c common
	fs := newFlags("setup", &c)
	yes := fs.Bool("yes", false, "answer yes to every question")
	port := fs.Int("p", defaultPort, "SOCKS5 port for the unit")
	listen := fs.String("l", defaultListen, "SOCKS5 listen address for the unit")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return setup.Run(ctx, setup.Options{Yes: *yes, Port: *port, Listen: *listen, In: os.Stdin, Out: os.Stdout})
}

// --- connect ---

func cmdConnect(args []string) error {
	var c common
	fs := newFlags("connect", &c)
	port := fs.Int("p", defaultPort, "SOCKS5 port")
	listen := fs.String("l", defaultListen, "SOCKS5 listen address")
	detach := fs.Bool("d", false, "run in the background")
	noAWG := fs.Bool("no-awg", false, "skip AmneziaWG (testing the MASQUE fallback)")
	health := fs.Duration("health-interval", 30*time.Second, "time between health checks")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *port < 1 || *port > 65535 {
		return fmt.Errorf("-p %d: want 1-65535", *port)
	}
	st, err := c.store()
	if err != nil {
		return err
	}
	if *detach {
		return detachSelf(st.Dir)
	}
	log := daemon.NewLogger(c.verbose, os.Stderr)
	r, err := c.runner(st.Dir, log)
	if err != nil {
		return err
	}
	if *listen != "127.0.0.1" && *listen != "::1" && *listen != "localhost" {
		log.Infof("warning: listening on %s - the proxy has no authentication", *listen)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Infof("warpalive %s: SOCKS5 on %s, state in %s", version, net.JoinHostPort(*listen, strconv.Itoa(*port)), st.Dir)
	d := daemon.New(daemon.Config{
		Store: st, WS: r, Log: log, Listen: *listen, Port: *port, NoAWG: *noAWG, HealthInterval: *health,
	})
	err = d.Run(ctx)
	log.Infof("stopped")
	return err
}

// detachSelf re-runs the same command without -d in a new session, output to
// a log file in the state dir.
func detachSelf(dir string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	var args []string
	for _, a := range os.Args[1:] {
		if a != "-d" && a != "--d" {
			args = append(args, a)
		}
	}
	logPath := filepath.Join(dir, "warpalive.log")
	lf, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	cmd := exec.Command(self, args...)
	cmd.Stdout, cmd.Stderr = lf, lf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	fmt.Printf("warpalive started in the background, pid %d, log %s\n", cmd.Process.Pid, logPath)
	return cmd.Process.Release()
}

// --- status ---

func cmdStatus(args []string) error {
	var c common
	fs := newFlags("status", &c)
	asJSON := fs.Bool("json", false, "print JSON")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	s, path, err := daemon.ReadStatus(c.statusDirs()...)
	if *asJSON {
		out := map[string]any{"running": err == nil}
		if s != nil {
			out["status"] = s
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
		if err != nil {
			return exitErr{3, err.Error()}
		}
		return nil
	}
	if err != nil {
		if s != nil {
			return exitErr{3, fmt.Sprintf("%v (last status from pid %d in %s)", err, s.PID, path)}
		}
		return exitErr{3, err.Error()}
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "State:\t%s\n", s.State)
	fmt.Fprintf(w, "SOCKS5:\tsocks5h://%s\n", net.JoinHostPort(s.Listen, strconv.Itoa(s.Port)))
	if s.Endpoint != "" {
		fmt.Fprintf(w, "Endpoint:\t%s\n", s.Endpoint)
		fmt.Fprintf(w, "Profile:\t%s\n", s.Profile)
	}
	if s.Node != "" {
		node := s.Node
		if s.ExitLoc != "" {
			node += " (exit seen as " + s.ExitLoc + ")"
		}
		fmt.Fprintf(w, "Node:\t%s\n", node)
	}
	if !s.Since.IsZero() && s.State == "connected" {
		fmt.Fprintf(w, "Up for:\t%s\n", time.Since(s.Since).Round(time.Second))
	}
	if !s.LastCheck.IsZero() {
		res := "ok"
		if !s.LastCheckOK {
			res = "FAILED"
		}
		fmt.Fprintf(w, "Last check:\t%s ago, %s\n", time.Since(s.LastCheck).Round(time.Second), res)
	}
	if s.Message != "" {
		fmt.Fprintf(w, "Doing:\t%s\n", s.Message)
	}
	fmt.Fprintf(w, "Pool:\t%d AmneziaWG, %d MASQUE working endpoints\n", s.PoolAWG, s.PoolMasque)
	fmt.Fprintf(w, "PID:\t%d\n", s.PID)
	return w.Flush()
}

// --- config ---

func cmdConfig(args []string) error {
	var c common
	fs := newFlags("config", &c)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	st, err := c.store()
	if err != nil {
		return err
	}
	state, err := st.Load()
	if err != nil {
		return err
	}
	var p store.Profile
	var addr, source string
	if s, _, err := daemon.ReadStatus(c.statusDirs()...); err == nil && s.Endpoint != "" && s.ProfileKey != "" {
		if prof, ok := state.Profile(s.ProfileKey); ok {
			p, addr, source = prof, s.Endpoint, "the endpoint warpalive is using now"
		}
	}
	if addr == "" {
		p, addr = bestSaved(state)
		source = "the best saved endpoint (warpalive is not connected)"
	}
	if addr == "" {
		return errors.New("no saved endpoints yet: run warpalive connect first")
	}
	acct := st.Path(daemon.AccountFile)
	fmt.Fprintf(os.Stderr, "# %s: %s, %s\n", source, addr, p.Label())
	fmt.Fprintln(os.Stderr, "# The key is warpalive's own: using this config elsewhere while warpalive runs breaks one of them.")
	if p.Proto == store.ProtoAWG {
		a, err := awgconf.LoadAccount(acct)
		if err != nil {
			return err
		}
		text, err := awgconf.Render(a, p, addr)
		if err != nil {
			return err
		}
		fmt.Print(text)
		return nil
	}
	r, err := c.runner(st.Dir, nil)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "# MASQUE has no AmneziaWG form; this is a usque config: usque socks -c FILE -s %s --http2\n", p.SNI)
	text, err := r.ConfOut(context.Background(), p.Args(), acct, addr)
	if err != nil {
		return err
	}
	fmt.Print(text)
	return nil
}

func bestSaved(st *store.State) (store.Profile, string) {
	for _, proto := range []string{store.ProtoAWG, store.ProtoMasque} {
		for _, p := range st.ProfilesByProto(proto) {
			for _, e := range st.EndpointsOf(p.Key()) {
				if st.Judge(e.Node, time.Time{}, time.Now()) != store.RejectHard {
					return p, e.Addr
				}
			}
		}
	}
	return store.Profile{}, ""
}

// --- list ---

func cmdList(args []string) error {
	var c common
	fs := newFlags("list", &c)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	st, err := c.store()
	if err != nil {
		return err
	}
	state, err := st.Load()
	if err != nil {
		return err
	}
	if len(state.Profiles) == 0 {
		fmt.Println("no saved endpoints")
	}
	now := time.Now()
	for _, proto := range []string{store.ProtoAWG, store.ProtoMasque} {
		for _, p := range state.ProfilesByProto(proto) {
			es := state.EndpointsOf(p.Key())
			fmt.Printf("\n%s - %d endpoint(s)\n", p.Label(), len(es))
			w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "  ENDPOINT\tNODE\tPING\tLAST OK\tLAST TRY\tFAILS\t")
			for _, e := range es {
				node := e.Node
				switch state.Judge(e.Node, now, now) {
				case store.RejectHard:
					node += " (ignored)"
				case store.RejectSoft:
					node += " (soft)"
				}
				fmt.Fprintf(w, "  %s\t%s\t%s\t%s\t%s\t%d\t\n", e.Addr, node, ms(e.PingMs), ago(e.LastOK, now), ago(e.LastTry, now), e.Fails)
			}
			w.Flush()
		}
	}
	if len(state.HardIgnore)+len(state.SoftIgnore) > 0 {
		fmt.Printf("\nignored: hard %v, soft %v\n", state.HardIgnore, state.SoftIgnore)
	}
	return nil
}

func ms(v float64) string {
	if v <= 0 {
		return "-"
	}
	return fmt.Sprintf("%.0fms", v)
}

func ago(t, now time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

// --- test ---

func cmdTest(args []string) error {
	var c common
	fs := newFlags("test", &c)
	proto := fs.String("proto", store.ProtoAWG, "awg or masque-h2")
	sni := fs.String("sni", "", "SNI for masque-h2 (default: the saved one)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: warpalive test IP:PORT")
	}
	host, port, err := ws.SplitAddr(pos[0])
	if err != nil {
		return err
	}
	st, err := c.store()
	if err != nil {
		return err
	}
	log := daemon.NewLogger(c.verbose, os.Stderr)
	r, err := c.runner(st.Dir, log)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	scanAcct := st.Path(daemon.ScanAccountFile)
	if err := r.Register(ctx, scanAcct); err != nil {
		return err
	}
	store.FixOwner(st.Dir, scanAcct)

	state, err := st.Load()
	if err != nil {
		return err
	}
	var p store.Profile
	var haveProfile bool
	switch *proto {
	case store.ProtoAWG:
		if ps := state.ProfilesByProto(store.ProtoAWG); len(ps) > 0 {
			p, haveProfile = ps[0], true
		}
	case store.ProtoMasque:
		if *sni != "" {
			p, haveProfile = store.Profile{Proto: store.ProtoMasque, SNI: *sni, Origin: "manual"}, true
		} else if ps := state.ProfilesByProto(store.ProtoMasque); len(ps) > 0 {
			p, haveProfile = ps[0], true
		} else {
			return errors.New("no MASQUE profile saved yet: pass --sni HOST")
		}
	default:
		return fmt.Errorf("--proto %q: want awg or masque-h2", *proto)
	}
	profArgs := []string{"-p", store.ProtoAWG}
	if haveProfile {
		profArgs = p.Args()
	}
	conf := filepath.Join(st.Dir, fmt.Sprintf(".test-%d.conf", time.Now().UnixNano()))
	defer os.Remove(conf)
	label := "awg, warpscout defaults"
	if haveProfile {
		label = p.Label()
	}
	fmt.Fprintf(os.Stderr, "testing %s with %s ...\n", net.JoinHostPort(host, strconv.Itoa(port)), label)
	opts := ws.ScanOpts{Profile: profArgs, Account: scanAcct, Targets: []string{host}, Port: port, Conf: conf}
	res, err := r.Scan(ctx, opts)
	if err == nil && len(res.Usable()) == 0 {
		// Endpoints flap; one miss is not a verdict.
		fmt.Fprintln(os.Stderr, "no answer, retrying once ...")
		res, err = r.Scan(ctx, opts)
	}
	if err != nil {
		return err
	}
	if !haveProfile {
		f, err := os.Open(conf)
		if err == nil {
			params, perr := ws.ParseAWGConf(f)
			f.Close()
			if perr == nil {
				p = store.Profile{Proto: store.ProtoAWG, Jc: params.Jc, Jmin: params.Jmin, Jmax: params.Jmax, I1: params.I1, Origin: "default"}
				haveProfile = true
			}
		}
	}
	usable := res.Usable()
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	now := time.Now()
	if len(usable) == 0 {
		if haveProfile {
			_ = st.Update(func(s *store.State) error { s.MarkFail(p.Key(), addr, now); return nil })
		}
		if len(res.Torn) > 0 {
			return exitErr{1, addr + ": handshake works but DPI tears the tunnel down"}
		}
		return exitErr{1, addr + ": does not work"}
	}
	e := usable[0]
	_ = st.Update(func(s *store.State) error {
		key := s.UpsertProfile(p, now)
		s.MarkOK(key, addr, store.Seen{Node: e.Node, SeenAs: e.SeenAs, PingMs: e.Ping()}, now)
		return nil
	})
	fmt.Printf("%s works: node %s (%s, %s), seen as %s, ping %s, loss %s\n",
		addr, e.Node, e.NodeCity, e.NodeCountry, e.SeenAs, ms(e.Ping()), pct(e.LossPct))
	state, _ = st.Load()
	switch state.Judge(e.Node, now, now) {
	case store.RejectHard:
		return exitErr{1, fmt.Sprintf("%s works, but node %s is hard-ignored: warpalive will not use it", addr, e.Node)}
	case store.RejectSoft:
		fmt.Printf("note: node %s is soft-ignored: used only when nothing else turns up for %s\n", e.Node, store.SoftGrace)
	}
	return nil
}

func pct(v *float64) string {
	if v == nil {
		return "-"
	}
	return fmt.Sprintf("%.0f%%", *v)
}

// --- ignore ---

func cmdIgnore(args []string) error {
	var c common
	fs := newFlags("ignore", &c)
	soft := fs.Bool("soft", false, "soft ignore: allowed after 3 minutes of search")
	nodes, err := parse(fs, args)
	if err != nil {
		return err
	}
	st, err := c.store()
	if err != nil {
		return err
	}
	if len(nodes) == 0 {
		state, err := st.Load()
		if err != nil {
			return err
		}
		fmt.Printf("hard: %s\nsoft: %s\n", joinOrNone(state.HardIgnore), joinOrNone(state.SoftIgnore))
		return nil
	}
	for _, n := range nodes {
		if !validNode(n) {
			return fmt.Errorf("%q is not an IATA node code (like DME, HEL, FRA)", n)
		}
	}
	return st.Update(func(s *store.State) error {
		kind := "hard"
		if *soft {
			kind = "soft"
		}
		for _, n := range nodes {
			s.Ignore(n, *soft)
			fmt.Printf("%s: %s-ignored\n", store.NormNode(n), kind)
		}
		return nil
	})
}

func cmdUnignore(args []string) error {
	var c common
	fs := newFlags("unignore", &c)
	nodes, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(nodes) == 0 {
		return errors.New("usage: warpalive unignore NODE...")
	}
	st, err := c.store()
	if err != nil {
		return err
	}
	return st.Update(func(s *store.State) error {
		for _, n := range nodes {
			if s.Unignore(n) {
				fmt.Printf("%s: no longer ignored\n", store.NormNode(n))
			} else {
				fmt.Printf("%s: was not ignored\n", store.NormNode(n))
			}
		}
		return nil
	})
}

func validNode(n string) bool {
	n = strings.TrimSpace(n)
	if len(n) != 3 {
		return false
	}
	for _, r := range n {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

func joinOrNone(l []string) string {
	if len(l) == 0 {
		return "(none)"
	}
	return strings.Join(l, ", ")
}

// --- forget ---

func cmdForget(args []string) error {
	var c common
	fs := newFlags("forget", &c)
	stale := fs.String("stale", "", "drop endpoints tried but not working for this long (30d, 12h)")
	all := fs.Bool("all", false, "drop every saved endpoint and profile")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if (*stale == "") == !*all {
		return errors.New("usage: warpalive forget --stale 30d | --all")
	}
	var age time.Duration
	if *stale != "" {
		var err error
		if age, err = parseAge(*stale); err != nil {
			return err
		}
	}
	st, err := c.store()
	if err != nil {
		return err
	}
	return st.Update(func(s *store.State) error {
		if *all {
			fmt.Printf("forgot all %d endpoint(s)\n", s.ForgetAll())
			return nil
		}
		fmt.Printf("forgot %d endpoint(s) that have not worked for %s\n", s.ForgetStale(age, time.Now()), *stale)
		return nil
	})
}

func parseAge(s string) (time.Duration, error) {
	if strings.HasSuffix(s, "d") {
		n, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("%q: want a duration like 30d or 12h", s)
		}
		return time.Duration(n * float64(24*time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%q: want a duration like 30d or 12h", s)
	}
	return d, nil
}
