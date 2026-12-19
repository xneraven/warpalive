package daemon

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"warpalive/internal/store"
)

// Status is what a running daemon publishes for "warpalive status".
type Status struct {
	PID         int       `json:"pid"`
	State       string    `json:"state"` // starting, searching, connecting, connected
	Listen      string    `json:"listen"`
	Port        int       `json:"port"`
	Proto       string    `json:"proto,omitempty"`
	Profile     string    `json:"profile,omitempty"`
	ProfileKey  string    `json:"profile_key,omitempty"`
	Endpoint    string    `json:"endpoint,omitempty"`
	Node        string    `json:"node,omitempty"`
	ExitLoc     string    `json:"exit_loc,omitempty"`
	Since       time.Time `json:"since,omitempty"`
	LastCheck   time.Time `json:"last_check,omitempty"`
	LastCheckOK bool      `json:"last_check_ok"`
	Message     string    `json:"message,omitempty"`
	PoolAWG     int       `json:"pool_awg"`
	PoolMasque  int       `json:"pool_masque"`
	StateDir    string    `json:"state_dir"`
	Updated     time.Time `json:"updated"`
}

const statusFile = "status.json"

// SystemRunDir is where a root daemon publishes its status outside systemd,
// readable by everyone (the state dir is root-only).
const SystemRunDir = "/run/warpalive"

// StatusDir picks where the status file goes: systemd's RuntimeDirectory;
// /run/warpalive when running as root; else the state dir.
func StatusDir(stateDir string) string {
	if d := os.Getenv("RUNTIME_DIRECTORY"); d != "" {
		return d
	}
	if os.Geteuid() == 0 {
		if err := os.MkdirAll(SystemRunDir, 0o755); err == nil {
			_ = os.Chmod(SystemRunDir, 0o755)
			return SystemRunDir
		}
	}
	return stateDir
}

func writeStatus(dir string, s Status) error {
	s.Updated = time.Now()
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteFileAtomic(dir, statusFile, append(b, '\n'), 0o644)
}

// ReadStatus finds the status of a live daemon. It looks in the given dirs in
// order and skips files whose process is gone.
func ReadStatus(dirs ...string) (*Status, string, error) {
	var stale *Status
	var stalePath string
	for _, d := range dirs {
		p := filepath.Join(d, statusFile)
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var s Status
		if json.Unmarshal(b, &s) != nil {
			continue
		}
		if Alive(s.PID) {
			return &s, p, nil
		}
		if stale == nil {
			stale, stalePath = &s, p
		}
	}
	if stale != nil {
		return stale, stalePath, errNotRunning
	}
	return nil, "", errNotRunning
}

var errNotRunning = errors.New("warpalive is not running")

// IsNotRunning reports whether err means no live daemon.
func IsNotRunning(err error) bool { return errors.Is(err, errNotRunning) }

// Alive reports whether pid exists.
func Alive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
