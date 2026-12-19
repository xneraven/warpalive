// Package awgconf renders an AmneziaWG 1.5 config from a warpscout account
// file, a profile and an endpoint, in the same layout warpscout writes.
package awgconf

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"warpalive/internal/store"
)

// Account is the part of warpscout-account.json a config needs.
type Account struct {
	PrivateKey    string `json:"private_key"`
	PeerPublicKey string `json:"peer_public_key"`
	IPv4          string `json:"ipv4"`
	IPv6          string `json:"ipv6"`
}

// LoadAccount reads a warpscout account file.
func LoadAccount(path string) (Account, error) {
	var a Account
	b, err := os.ReadFile(path)
	if err != nil {
		return a, err
	}
	if err := json.Unmarshal(b, &a); err != nil {
		return a, fmt.Errorf("%s: %w", path, err)
	}
	if a.PrivateKey == "" || a.PeerPublicKey == "" {
		return a, fmt.Errorf("%s holds no WireGuard keys", path)
	}
	if a.IPv4 == "" {
		a.IPv4 = "172.16.0.2"
	}
	return a, nil
}

// Render writes the config. Only IPv4 goes in, as warpscout does by default.
func Render(a Account, p store.Profile, endpoint string) (string, error) {
	if p.Proto != store.ProtoAWG {
		return "", errors.New("not an AmneziaWG profile")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", a.PrivateKey)
	fmt.Fprintf(&b, "Address = %s/32\n", a.IPv4)
	fmt.Fprintf(&b, "DNS = 1.1.1.1, 1.0.0.1\n")
	fmt.Fprintf(&b, "Jc = %d\n", p.Jc)
	fmt.Fprintf(&b, "Jmin = %d\n", p.Jmin)
	fmt.Fprintf(&b, "Jmax = %d\n", p.Jmax)
	if p.I1 != "" {
		fmt.Fprintf(&b, "I1 = %s\n", p.I1)
	}
	fmt.Fprintf(&b, "\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", a.PeerPublicKey)
	fmt.Fprintf(&b, "Endpoint = %s\n", endpoint)
	fmt.Fprintf(&b, "AllowedIPs = 0.0.0.0/0\n")
	fmt.Fprintf(&b, "PersistentKeepalive = 25\n")
	return b.String(), nil
}
