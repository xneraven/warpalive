// Package store keeps warpalive's persistent state: obfuscation profiles, the
// pool of endpoints that worked, and the node ignore lists. Everything lives in
// one JSON file guarded by an flock, so the daemon and one-shot commands
// (ignore, forget, test) can change it concurrently.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	ProtoAWG    = "awg"
	ProtoMasque = "masque-h2"

	// PoolCap is how many endpoints one profile keeps.
	PoolCap = 30

	stateFile = "state.json"
	lockFile  = "state.lock"
)

// Profile is one way of connecting: the protocol plus the concrete obfuscation
// parameters. Endpoints are pooled per profile.
type Profile struct {
	Proto string `json:"proto"`
	Jc    int    `json:"jc,omitempty"`
	Jmin  int    `json:"jmin,omitempty"`
	Jmax  int    `json:"jmax,omitempty"`
	I1    string `json:"i1,omitempty"`
	SNI   string `json:"sni,omitempty"`
	// Origin records how the profile was found ("default", "gen-i1 quic", "find-sni").
	Origin  string    `json:"origin,omitempty"`
	Created time.Time `json:"created"`
	LastOK  time.Time `json:"last_ok,omitempty"`
}

// Key identifies a profile by its parameters, so the same set found twice is
// stored once.
func (p Profile) Key() string {
	if p.Proto == ProtoMasque {
		return p.Proto + "|" + p.SNI
	}
	return fmt.Sprintf("%s|%d|%d|%d|%s", p.Proto, p.Jc, p.Jmin, p.Jmax, p.I1)
}

// Args are the warpscout flags selecting this profile.
func (p Profile) Args() []string {
	if p.Proto == ProtoMasque {
		return []string{"-p", ProtoMasque, "-masque-sni", p.SNI}
	}
	i1 := p.I1
	if i1 == "" {
		i1 = "none"
	}
	return []string{"-p", ProtoAWG,
		"-jc", fmt.Sprint(p.Jc), "-jmin", fmt.Sprint(p.Jmin), "-jmax", fmt.Sprint(p.Jmax),
		"-i1", i1}
}

// Label is a short human description.
func (p Profile) Label() string {
	if p.Proto == ProtoMasque {
		return "masque-h2 sni=" + p.SNI
	}
	l := fmt.Sprintf("awg jc=%d jmin=%d jmax=%d", p.Jc, p.Jmin, p.Jmax)
	if p.Origin != "" {
		l += " (" + p.Origin + ")"
	}
	return l
}

// Endpoint is one address tried under one profile.
type Endpoint struct {
	Addr    string    `json:"addr"`
	Profile string    `json:"profile"`
	Node    string    `json:"node,omitempty"`
	SeenAs  string    `json:"seen_as,omitempty"`
	PingMs  float64   `json:"ping_ms,omitempty"`
	Added   time.Time `json:"added"`
	LastOK  time.Time `json:"last_ok,omitempty"`
	LastTry time.Time `json:"last_try,omitempty"`
	Fails   int       `json:"fails,omitempty"`
}

// Healthy reports whether the latest attempt succeeded.
func (e Endpoint) Healthy() bool {
	return !e.LastOK.IsZero() && !e.LastOK.Before(e.LastTry)
}

type State struct {
	Version    int        `json:"version"`
	Profiles   []Profile  `json:"profiles"`
	Endpoints  []Endpoint `json:"endpoints"`
	HardIgnore []string   `json:"hard_ignore,omitempty"`
	SoftIgnore []string   `json:"soft_ignore,omitempty"`
}

// Store is the state file in a directory.
type Store struct {
	Dir string
}

func New(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{Dir: dir}, nil
}

func (s *Store) Path(name string) string { return filepath.Join(s.Dir, name) }

func (s *Store) lock(how int) (*os.File, error) {
	f, err := os.OpenFile(s.Path(lockFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	FixOwner(s.Dir, f.Name())
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func (s *Store) read() (*State, error) {
	st := &State{Version: 1}
	b, err := os.ReadFile(s.Path(stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, fmt.Errorf("%s: %w", s.Path(stateFile), err)
	}
	return st, nil
}

// Load returns a snapshot of the state.
func (s *Store) Load() (*State, error) {
	l, err := s.lock(syscall.LOCK_SH)
	if err != nil {
		return nil, err
	}
	defer l.Close()
	return s.read()
}

// Update runs fn on the state under an exclusive lock and saves the result
// unless fn fails.
func (s *Store) Update(fn func(*State) error) error {
	l, err := s.lock(syscall.LOCK_EX)
	if err != nil {
		return err
	}
	defer l.Close()
	st, err := s.read()
	if err != nil {
		return err
	}
	if err := fn(st); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(s.Dir, stateFile, append(b, '\n'), 0o600)
}

// WriteFileAtomic writes dir/name through a temp file and rename, and gives
// the result to the directory's owner (the service user under DynamicUser,
// when a command runs as root).
func WriteFileAtomic(dir, name string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	dst := filepath.Join(dir, name)
	if err := os.Rename(tmp.Name(), dst); err != nil {
		return err
	}
	FixOwner(dir, dst)
	return nil
}

// FixOwner gives path to the owner of dir when running as root.
func FixOwner(dir, path string) {
	if os.Geteuid() != 0 {
		return
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		_ = os.Chown(path, int(st.Uid), int(st.Gid))
	}
}

// --- profiles ---

// Profile returns the profile with key k.
func (st *State) Profile(k string) (Profile, bool) {
	for _, p := range st.Profiles {
		if p.Key() == k {
			return p, true
		}
	}
	return Profile{}, false
}

// UpsertProfile stores p unless one with the same parameters exists and
// returns its key.
func (st *State) UpsertProfile(p Profile, now time.Time) string {
	k := p.Key()
	for _, q := range st.Profiles {
		if q.Key() == k {
			return k
		}
	}
	p.Created = now
	st.Profiles = append(st.Profiles, p)
	return k
}

// ProfilesByProto returns the profiles of one protocol, most recently working first.
func (st *State) ProfilesByProto(proto string) []Profile {
	var out []Profile
	for _, p := range st.Profiles {
		if p.Proto == proto {
			out = append(out, p)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].LastOK.After(out[j].LastOK) })
	return out
}

// --- endpoints ---

func (st *State) find(profile, addr string) int {
	for i, e := range st.Endpoints {
		if e.Profile == profile && e.Addr == addr {
			return i
		}
	}
	return -1
}

// Endpoint returns one stored endpoint.
func (st *State) Endpoint(profile, addr string) (Endpoint, bool) {
	if i := st.find(profile, addr); i >= 0 {
		return st.Endpoints[i], true
	}
	return Endpoint{}, false
}

// EndpointsOf returns a profile's endpoints, most recently working first.
func (st *State) EndpointsOf(profile string) []Endpoint {
	var out []Endpoint
	for _, e := range st.Endpoints {
		if e.Profile == profile {
			out = append(out, e)
		}
	}
	sortEndpoints(out)
	return out
}

func sortEndpoints(es []Endpoint) {
	sort.SliceStable(es, func(i, j int) bool {
		a, b := es[i], es[j]
		if a.Healthy() != b.Healthy() {
			return a.Healthy()
		}
		if !a.LastOK.Equal(b.LastOK) {
			return a.LastOK.After(b.LastOK)
		}
		return a.PingMs < b.PingMs
	})
}

// Seen holds what a check learned about an endpoint.
type Seen struct {
	Node   string
	SeenAs string
	PingMs float64
}

// MarkOK records a successful check, adding the endpoint if new.
func (st *State) MarkOK(profile, addr string, s Seen, now time.Time) {
	i := st.find(profile, addr)
	if i < 0 {
		st.Endpoints = append(st.Endpoints, Endpoint{Addr: addr, Profile: profile, Added: now})
		i = len(st.Endpoints) - 1
	}
	e := &st.Endpoints[i]
	e.LastOK, e.LastTry, e.Fails = now, now, 0
	if s.Node != "" {
		e.Node = s.Node
	}
	if s.SeenAs != "" {
		e.SeenAs = s.SeenAs
	}
	if s.PingMs > 0 {
		e.PingMs = s.PingMs
	}
	for j := range st.Profiles {
		if st.Profiles[j].Key() == profile {
			st.Profiles[j].LastOK = now
		}
	}
	st.trim(profile)
}

// MarkFail records a failed attempt on a known endpoint.
func (st *State) MarkFail(profile, addr string, now time.Time) {
	if i := st.find(profile, addr); i >= 0 {
		st.Endpoints[i].LastTry = now
		st.Endpoints[i].Fails++
	}
}

// trim keeps at most PoolCap endpoints of a profile, dropping those that have
// gone longest without working.
func (st *State) trim(profile string) {
	es := st.EndpointsOf(profile)
	if len(es) <= PoolCap {
		return
	}
	drop := map[string]bool{}
	for _, e := range es[PoolCap:] {
		drop[e.Addr] = true
	}
	kept := st.Endpoints[:0]
	for _, e := range st.Endpoints {
		if !(e.Profile == profile && drop[e.Addr]) {
			kept = append(kept, e)
		}
	}
	st.Endpoints = kept
}

// HealthyCount counts endpoints of a protocol whose last attempt succeeded.
func (st *State) HealthyCount(proto string) int {
	n := 0
	for _, e := range st.Endpoints {
		if p, ok := st.Profile(e.Profile); ok && p.Proto == proto && e.Healthy() {
			n++
		}
	}
	return n
}

// ForgetStale drops endpoints that were tried but have not worked for longer
// than age, and returns how many went. Endpoints never tried are kept.
func (st *State) ForgetStale(age time.Duration, now time.Time) int {
	kept := st.Endpoints[:0]
	n := 0
	for _, e := range st.Endpoints {
		lastGood := e.LastOK
		if lastGood.IsZero() {
			lastGood = e.Added
		}
		if !e.LastTry.IsZero() && !e.Healthy() && now.Sub(lastGood) > age {
			n++
			continue
		}
		kept = append(kept, e)
	}
	st.Endpoints = kept
	st.dropEmptyProfiles()
	return n
}

// ForgetAll drops every endpoint and profile; ignore lists stay.
func (st *State) ForgetAll() int {
	n := len(st.Endpoints)
	st.Endpoints = nil
	st.Profiles = nil
	return n
}

func (st *State) dropEmptyProfiles() {
	used := map[string]bool{}
	for _, e := range st.Endpoints {
		used[e.Profile] = true
	}
	kept := st.Profiles[:0]
	for _, p := range st.Profiles {
		if used[p.Key()] {
			kept = append(kept, p)
		}
	}
	st.Profiles = kept
}

// --- ignore lists ---

// NormNode upper-cases an IATA code.
func NormNode(n string) string { return strings.ToUpper(strings.TrimSpace(n)) }

func has(list []string, n string) bool {
	for _, x := range list {
		if x == n {
			return true
		}
	}
	return false
}

func without(list []string, n string) []string {
	out := list[:0]
	for _, x := range list {
		if x != n {
			out = append(out, x)
		}
	}
	return out
}

// Ignore adds a node to the hard or soft list, removing it from the other.
func (st *State) Ignore(node string, soft bool) {
	node = NormNode(node)
	st.HardIgnore = without(st.HardIgnore, node)
	st.SoftIgnore = without(st.SoftIgnore, node)
	if soft {
		st.SoftIgnore = append(st.SoftIgnore, node)
	} else {
		st.HardIgnore = append(st.HardIgnore, node)
	}
	sort.Strings(st.HardIgnore)
	sort.Strings(st.SoftIgnore)
}

// Unignore removes a node from both lists and reports whether it was listed.
func (st *State) Unignore(node string) bool {
	node = NormNode(node)
	was := has(st.HardIgnore, node) || has(st.SoftIgnore, node)
	st.HardIgnore = without(st.HardIgnore, node)
	st.SoftIgnore = without(st.SoftIgnore, node)
	return was
}

// SoftGrace is how long a search refuses soft-ignored nodes.
var SoftGrace = 3 * time.Minute

// Verdict says whether a node is acceptable.
type Verdict int

const (
	Accept Verdict = iota
	RejectSoft
	RejectHard
)

// Judge decides on node for a search running since searchStart. An unknown
// node ("") is accepted.
func (st *State) Judge(node string, searchStart, now time.Time) Verdict {
	node = NormNode(node)
	switch {
	case node == "":
		return Accept
	case has(st.HardIgnore, node):
		return RejectHard
	case has(st.SoftIgnore, node) && now.Sub(searchStart) < SoftGrace:
		return RejectSoft
	}
	return Accept
}
