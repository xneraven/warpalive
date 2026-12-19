// Package ws runs the warpscout binary: register, scan, find-sni and socks.
package ws

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// DefaultInstall is where setup puts warpscout.
const DefaultInstall = "/usr/local/bin/warpscout"

// Find locates warpscout in PATH or /usr/local/bin.
func Find() (string, error) {
	if p, err := exec.LookPath("warpscout"); err == nil {
		return p, nil
	}
	if fi, err := os.Stat(DefaultInstall); err == nil && !fi.IsDir() {
		return DefaultInstall, nil
	}
	return "", errors.New("warpscout not found in PATH or " + DefaultInstall + ": run \"warpalive setup\"")
}

// Runner starts warpscout with a fixed working directory and environment.
type Runner struct {
	Bin string
	// Dir is the working directory (the state dir).
	Dir string
	// KeepProxyEnv passes http(s)_proxy/all_proxy through to warpscout.
	KeepProxyEnv bool
	// Debug, when set, receives warpscout's progress lines.
	Debug func(format string, args ...any)
}

func (r *Runner) debugf(format string, args ...any) {
	if r.Debug != nil {
		r.Debug(format, args...)
	}
}

var proxyVars = map[string]bool{
	"http_proxy": true, "https_proxy": true, "all_proxy": true, "no_proxy": true,
}

func (r *Runner) env() []string {
	var out []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if !r.KeepProxyEnv && proxyVars[strings.ToLower(k)] {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "NO_COLOR=1")
}

func (r *Runner) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, r.Bin, args...)
	cmd.Dir = r.Dir
	cmd.Env = r.env()
	cmd.SysProcAttr = sysProcAttr()
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

// lineWriter forwards complete lines to a debug function and keeps the tail.
type lineWriter struct {
	mu    sync.Mutex
	buf   []byte
	first string
	tail  []string
	fn    func(string)
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexAny(w.buf, "\r\n")
		if i < 0 {
			break
		}
		line := strings.TrimSpace(string(w.buf[:i]))
		w.buf = w.buf[i+1:]
		if line == "" || progressLine.MatchString(line) || boxLine.MatchString(line) {
			continue
		}
		if w.first == "" {
			w.first = line
		}
		w.tail = append(w.tail, line)
		if len(w.tail) > 8 {
			w.tail = w.tail[1:]
		}
		if w.fn != nil {
			w.fn(line)
		}
	}
	return len(p), nil
}

// First is the first line written, where flag errors land.
func (w *lineWriter) First() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.first
}

func (w *lineWriter) Tail() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return strings.Join(w.tail, "; ")
}

var (
	progressLine = regexp.MustCompile(`^\d+/\d+$`)
	boxLine      = regexp.MustCompile(`^[╭╰─│]`)
)

func (r *Runner) stderrSink(prefix string) *lineWriter {
	return &lineWriter{fn: func(l string) { r.debugf("%s%s", prefix, l) }}
}

// Register creates a WARP account file unless it exists.
func (r *Runner) Register(ctx context.Context, account string) error {
	if _, err := os.Stat(account); err == nil {
		return nil
	}
	cmd := r.command(ctx, "register", "-plain", "-a", account)
	sink := r.stderrSink("register: ")
	cmd.Stdout, cmd.Stderr = sink, sink
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("warpscout register: %v (%s)", err, sink.Tail())
	}
	if _, err := os.Stat(account); err != nil {
		return fmt.Errorf("warpscout register wrote no %s", account)
	}
	return nil
}

// usageErr is Go's flag package exiting on an unknown flag.
func usageErr(err error) bool {
	var ee *exec.ExitError
	return errors.As(err, &ee) && ee.ExitCode() == 2
}

// required lists, per warpscout command, the flags warpalive passes.
var required = []struct {
	cmd   string
	flags []string
}{
	{"register", []string{"-account", "-plain"}},
	{"scan", []string{"-json", "-no-report", "-tun-ping", "-account", "-proto", "-target", "-port",
		"-exclude-node", "-conf", "-jc", "-jmin", "-jmax", "-i1", "-gen-i1", "-masque-sni"}},
	{"find-sni", []string{"-proto", "-plain", "-account"}},
	{"socks", []string{"-account", "-endpoint", "-listen", "-port", "-timeout", "-proto",
		"-jc", "-jmin", "-jmax", "-i1", "-masque-sni"}},
}

var flagToken = regexp.MustCompile(`(?m)(?:^|[\s,])(-[a-z0-9][a-z0-9-]*)\b`)

// Version returns "warpscout version".
func (r *Runner) Version(ctx context.Context) string {
	out, err := r.command(ctx, "version").Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

// Check makes sure this warpscout knows every flag warpalive uses, reading
// each command's -h. An old release fails here with the flags it lacks.
func (r *Runner) Check(ctx context.Context) error {
	var missing []string
	for _, c := range required {
		out, _ := r.command(ctx, c.cmd, "-h").CombinedOutput()
		have := map[string]bool{}
		for _, m := range flagToken.FindAllStringSubmatch(string(out), -1) {
			have[m[1]] = true
		}
		if len(have) == 0 {
			missing = append(missing, "command "+c.cmd)
			continue
		}
		for _, f := range c.flags {
			if !have[f] {
				missing = append(missing, c.cmd+" "+f)
			}
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%s (version %s) is too old for warpalive, it lacks: %s",
			r.Bin, r.Version(ctx), strings.Join(missing, ", "))
	}
	return nil
}

// Endpoint is one entry of warpscout's JSON result (schema warpscout-v1).
type Endpoint struct {
	Endpoint    string   `json:"endpoint"`
	IP          string   `json:"ip"`
	Port        int      `json:"port"`
	SeenAs      string   `json:"seen_as"`
	Node        string   `json:"node"`
	NodeCity    string   `json:"node_city"`
	NodeCountry string   `json:"node_country"`
	PingMs      *float64 `json:"ping_ms"`
	TunPingMs   *float64 `json:"tun_ping_ms"`
	LossPct     *float64 `json:"loss_pct"`
	Measured    bool     `json:"measured"`
	Torn        bool     `json:"torn"`
}

// Ping is the in-tunnel ping when measured, else the endpoint ping, else 0.
func (e Endpoint) Ping() float64 {
	if e.TunPingMs != nil {
		return *e.TunPingMs
	}
	if e.PingMs != nil {
		return *e.PingMs
	}
	return 0
}

// Result is warpscout's JSON result.
type Result struct {
	Proto        string     `json:"proto"`
	Total        int        `json:"total"`
	WorkingCount int        `json:"working_count"`
	Working      []Endpoint `json:"working"`
	Torn         []Endpoint `json:"torn"`
}

// Usable returns working endpoints with no in-tunnel loss problems.
func (r *Result) Usable() []Endpoint {
	var out []Endpoint
	for _, e := range r.Working {
		if e.Torn || (e.LossPct != nil && *e.LossPct >= 50) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// ScanOpts describes one scan.
type ScanOpts struct {
	// Profile are the protocol/obfuscation flags (store.Profile.Args or a
	// generator such as "-p awg -gen-i1 quic").
	Profile []string
	Account string
	// Targets limits the scan to these addresses; Port goes with them.
	Targets []string
	Port    int
	// ExcludeNodes passes -exclude-node.
	ExcludeNodes []string
	// Conf, when set, is where warpscout writes the config of the best endpoint.
	Conf string
}

// Scan runs warpscout scan and returns its JSON result. A scan that finds
// nothing returns an empty result, not an error.
func (r *Runner) Scan(ctx context.Context, o ScanOpts) (*Result, error) {
	args := []string{"scan", "-json", "-no-report", "-P", "-a", o.Account}
	args = append(args, o.Profile...)
	if len(o.Targets) > 0 {
		args = append(args, "-target", strings.Join(o.Targets, ","))
	}
	if o.Port > 0 {
		args = append(args, "-port", strconv.Itoa(o.Port))
	}
	if len(o.ExcludeNodes) > 0 {
		args = append(args, "-exclude-node", strings.Join(o.ExcludeNodes, ","))
	}
	if o.Conf != "" {
		args = append(args, "-conf", o.Conf)
	}
	r.debugf("run: warpscout %s", strings.Join(args, " "))
	cmd := r.command(ctx, args...)
	var out bytes.Buffer
	sink := r.stderrSink("  scan: ")
	cmd.Stdout, cmd.Stderr = &out, sink
	runErr := cmd.Run()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	res := &Result{}
	if out.Len() == 0 || json.Unmarshal(out.Bytes(), res) != nil {
		if usageErr(runErr) {
			return nil, fmt.Errorf("warpscout scan rejected its arguments: %s", sink.First())
		}
		if runErr != nil {
			return nil, fmt.Errorf("warpscout scan: %v (%s)", runErr, sink.Tail())
		}
		return nil, fmt.Errorf("warpscout scan: unreadable output (%s)", sink.Tail())
	}
	return res, nil
}

var sniRe = regexp.MustCompile(`-masque-sni\s+(\S+)`)

// FindSNI runs find-sni for masque-h2 and returns the SNI it suggests.
func (r *Runner) FindSNI(ctx context.Context, account string) (string, error) {
	args := []string{"find-sni", "-p", "masque-h2", "-plain", "-a", account}
	r.debugf("run: warpscout %s", strings.Join(args, " "))
	cmd := r.command(ctx, args...)
	var out bytes.Buffer
	sink := r.stderrSink("  find-sni: ")
	cmd.Stdout, cmd.Stderr = &out, sink
	runErr := cmd.Run()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if m := sniRe.FindStringSubmatch(out.String()); m != nil {
		return m[1], nil
	}
	if usageErr(runErr) {
		return "", fmt.Errorf("warpscout find-sni rejected its arguments: %s", sink.First())
	}
	if runErr != nil {
		return "", fmt.Errorf("warpscout find-sni: %v (%s)", runErr, sink.Tail())
	}
	return "", errors.New("find-sni found no working SNI")
}

// ConfOut runs a targeted scan of one endpoint and returns the config text
// warpscout writes for it (usque JSON for MASQUE).
func (r *Runner) ConfOut(ctx context.Context, profile []string, account, addr string) (string, error) {
	host, port, err := SplitAddr(addr)
	if err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp("", "warpalive-conf-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	conf := filepath.Join(tmp, "conf")
	res, err := r.Scan(ctx, ScanOpts{Profile: profile, Account: account, Targets: []string{host}, Port: port, Conf: conf})
	if err != nil {
		return "", err
	}
	if res.WorkingCount == 0 {
		return "", fmt.Errorf("%s does not answer right now", addr)
	}
	b, err := os.ReadFile(conf)
	return string(b), err
}

// SplitAddr splits ip:port.
func SplitAddr(addr string) (string, int, error) {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return "", 0, fmt.Errorf("%q: want ip:port", addr)
	}
	p, err := strconv.Atoi(addr[i+1:])
	if err != nil || p < 1 || p > 65535 {
		return "", 0, fmt.Errorf("%q: bad port", addr)
	}
	return strings.Trim(addr[:i], "[]"), p, nil
}

// AWGParams are the obfuscation lines of an AmneziaWG config.
type AWGParams struct {
	Jc, Jmin, Jmax int
	I1             string
}

// ParseAWGConf reads Jc/Jmin/Jmax/I1 from a .conf warpscout wrote.
func ParseAWGConf(r io.Reader) (AWGParams, error) {
	var p AWGParams
	seen := 0
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		var err error
		switch k {
		case "Jc":
			p.Jc, err = strconv.Atoi(v)
			seen++
		case "Jmin":
			p.Jmin, err = strconv.Atoi(v)
			seen++
		case "Jmax":
			p.Jmax, err = strconv.Atoi(v)
			seen++
		case "I1":
			p.I1 = v
		}
		if err != nil {
			return p, fmt.Errorf("%s: %v", k, err)
		}
	}
	if seen < 3 {
		return p, errors.New("config has no Jc/Jmin/Jmax")
	}
	return p, sc.Err()
}

// Socks is a running "warpscout socks".
type Socks struct {
	cmd  *exec.Cmd
	sink *lineWriter
	done chan struct{}
	err  error
}

// SocksOpts describes the proxy to start.
type SocksOpts struct {
	Profile  []string
	Account  string
	Endpoint string
	Listen   string
	Port     int
}

// StartSocks launches warpscout socks in the background.
func (r *Runner) StartSocks(o SocksOpts) (*Socks, error) {
	args := []string{"socks", "-a", o.Account, "-e", o.Endpoint, "-l", o.Listen, "-P", strconv.Itoa(o.Port), "-t", "5"}
	args = append(args, o.Profile...)
	r.debugf("run: warpscout %s", strings.Join(args, " "))
	cmd := r.command(context.Background(), args...)
	s := &Socks{cmd: cmd, sink: r.stderrSink("  socks: "), done: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = s.sink, s.sink
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		s.err = cmd.Wait()
		close(s.done)
	}()
	return s, nil
}

// Done is closed when the process exits.
func (s *Socks) Done() <-chan struct{} { return s.done }

// PID of the process.
func (s *Socks) PID() int { return s.cmd.Process.Pid }

// ExitReason describes why the process ended.
func (s *Socks) ExitReason() string {
	msg := "exited"
	if s.err != nil {
		msg = s.err.Error()
	}
	if t := s.sink.Tail(); t != "" {
		msg += " (" + t + ")"
	}
	return msg
}

// Stop terminates the process and waits for it.
func (s *Socks) Stop() {
	select {
	case <-s.done:
		return
	default:
	}
	_ = s.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-s.done:
	case <-time.After(3 * time.Second):
		_ = s.cmd.Process.Kill()
		<-s.done
	}
}
