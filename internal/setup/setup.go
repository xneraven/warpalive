// Package setup installs warpscout, the warpalive binary and the systemd unit.
package setup

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"warpalive/internal/ws"
)

const (
	BinDir   = "/usr/local/bin"
	UnitPath = "/etc/systemd/system/warpalive.service"
	UnitName = "warpalive.service"
	repoAPI  = "https://api.github.com/repos/vernette/warpscout/releases/latest"
)

// Options of a setup run.
type Options struct {
	Yes    bool
	Port   int
	Listen string
	In     io.Reader
	Out    io.Writer
}

func (o Options) ask(q string) bool {
	if o.Yes {
		fmt.Fprintf(o.Out, "%s yes (--yes)\n", q)
		return true
	}
	fmt.Fprintf(o.Out, "%s [y/N] ", q)
	line, _ := bufio.NewReader(o.In).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes", "д", "да":
		return true
	}
	return false
}

// Run performs the setup.
func Run(ctx context.Context, o Options) error {
	if os.Geteuid() != 0 {
		return errors.New("setup writes to /usr/local/bin and /etc/systemd: run it as root (sudo warpalive setup)")
	}

	// 1. warpscout
	if p, err := ws.Find(); err == nil {
		r := &ws.Runner{Bin: p, Dir: os.TempDir()}
		if cerr := r.Check(ctx); cerr == nil {
			fmt.Fprintf(o.Out, "warpscout: found %s (%s)\n", p, r.Version(ctx))
		} else {
			fmt.Fprintf(o.Out, "warpscout: %v\n", cerr)
			if p != ws.DefaultInstall {
				return fmt.Errorf("update %s yourself (it is not in %s), or remove it and run setup again", p, BinDir)
			}
			if !o.ask("Replace it with the latest warpscout release?") {
				return errors.New("warpalive needs a newer warpscout")
			}
			ver, err := installWarpscout(ctx, o.Out)
			if err != nil {
				return fmt.Errorf("warpscout download: %w", err)
			}
			fmt.Fprintf(o.Out, "warpscout: updated to %s\n", ver)
		}
	} else {
		fmt.Fprintln(o.Out, "warpscout: not found")
		if !o.ask("Download the latest warpscout release to " + BinDir + "?") {
			return errors.New("warpscout is required; install it and run setup again")
		}
		ver, err := installWarpscout(ctx, o.Out)
		if err != nil {
			return fmt.Errorf("warpscout download: %w", err)
		}
		fmt.Fprintf(o.Out, "warpscout: installed %s to %s\n", ver, ws.DefaultInstall)
	}

	// 2. warpalive itself
	self, err := os.Executable()
	if err != nil {
		return err
	}
	self, _ = filepath.EvalSymlinks(self)
	target := filepath.Join(BinDir, "warpalive")
	if self != target {
		if err := copyFile(self, target); err != nil {
			return fmt.Errorf("install warpalive: %w", err)
		}
		fmt.Fprintf(o.Out, "warpalive: installed to %s\n", target)
	} else {
		fmt.Fprintf(o.Out, "warpalive: %s\n", target)
	}

	// 3. unit
	if _, err := os.Stat(UnitPath); err == nil {
		fmt.Fprintf(o.Out, "systemd: %s exists, left as is\n", UnitPath)
		return nil
	}
	if err := os.WriteFile(UnitPath, []byte(Unit(target, o.Listen, o.Port)), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(o.Out, "systemd: wrote %s (port %d)\n", UnitPath, o.Port)
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	if o.ask("Enable and start " + UnitName + " now?") {
		if err := systemctl("enable", "--now", UnitName); err != nil {
			return err
		}
		fmt.Fprintf(o.Out, "systemd: %s enabled and started; watch it with: journalctl -fu warpalive\n", UnitName)
	} else {
		fmt.Fprintf(o.Out, "systemd: start it later with: systemctl enable --now %s\n", UnitName)
	}
	return nil
}

// Unit is the systemd unit text.
func Unit(bin, listen string, port int) string {
	args := fmt.Sprintf("connect -p %d", port)
	if listen != "" && listen != "127.0.0.1" {
		args += " -l " + listen
	}
	return fmt.Sprintf(`[Unit]
Description=warpalive: SOCKS5 proxy over Cloudflare WARP that keeps itself working
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=%s %s
Restart=always
RestartSec=10
DynamicUser=yes
StateDirectory=warpalive
RuntimeDirectory=warpalive
RuntimeDirectoryMode=0755
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
`, bin, args)
}

func systemctl(args ...string) error {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func goarchAsset() (string, error) {
	switch runtime.GOARCH {
	case "amd64", "arm64", "mips", "mipsle":
		return runtime.GOARCH, nil
	}
	return "", fmt.Errorf("no warpscout build for linux/%s", runtime.GOARCH)
}

type release struct {
	Tag    string `json:"tag_name"`
	Assets []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

func installWarpscout(ctx context.Context, out io.Writer) (string, error) {
	arch, err := goarchAsset()
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 5 * time.Minute}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, repoAPI, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub API: HTTP %d", resp.StatusCode)
	}
	var rel release
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return "", err
	}
	ver := strings.TrimPrefix(rel.Tag, "v")
	want := fmt.Sprintf("warpscout_%s_linux_%s.tar.gz", ver, arch)
	var url string
	for _, a := range rel.Assets {
		if a.Name == want {
			url = a.URL
		}
	}
	if url == "" {
		return "", fmt.Errorf("release %s has no %s", rel.Tag, want)
	}
	fmt.Fprintf(out, "downloading %s\n", url)
	req, _ = http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp2, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download: HTTP %d", resp2.StatusCode)
	}
	gz, err := gzip.NewReader(resp2.Body)
	if err != nil {
		return "", err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return "", errors.New("archive holds no warpscout binary")
		}
		if err != nil {
			return "", err
		}
		if h.Typeflag != tar.TypeReg || filepath.Base(h.Name) != "warpscout" {
			continue
		}
		if err := writeExec(ws.DefaultInstall, io.LimitReader(tr, 256<<20)); err != nil {
			return "", err
		}
		return rel.Tag, nil
	}
}

func writeExec(dst string, r io.Reader) error {
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".warpalive-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, r); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

func copyFile(src, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	return writeExec(dst, f)
}
