# warpalive

Run `warpalive connect` and you get a SOCKS5 proxy on port 41080. warpalive does everything needed on its own:
- registers a Cloudflare WARP account
- finds a working node and obfuscation method
- connects and exposes a SOCKS proxy
- watches the connection, restarting it and looking for new live nodes when needed


## Under the hood

warpalive is a wrapper around [warpscout](https://github.com/vernette/warpscout). All the actual work (registration, node search, picking the obfuscation, and even the tunnel itself) is done by warpscout.

## Install

Download the latest build (`amd64` or `arm64`):

```sh
curl -fLo warpalive https://github.com/xneraven/warpalive/releases/latest/download/warpalive-linux-amd64
chmod +x warpalive
sudo ./warpalive setup          # asks before downloading warpscout; --yes skips the questions
```

Or build from source: `go build -trimpath -o warpalive .`

`setup` installs warpscout (latest release) and warpalive into `/usr/local/bin`
and, unless it exists, `/etc/systemd/system/warpalive.service` (DynamicUser,
state in `/var/lib/warpalive`), then enables it. `-p PORT` sets the port in the
unit.

Without systemd: `warpalive connect [-p PORT] [-v]` in the foreground, `-d` in
the background (log in the state dir).

## Use

```sh
curl -x socks5h://127.0.0.1:41080 https://www.cloudflare.com/cdn-cgi/trace
warpalive status                  # works without sudo
sudo warpalive config             # AmneziaWG config of the current endpoint
sudo warpalive list               # saved endpoints
sudo warpalive test 8.34.70.90:2408
sudo warpalive ignore DME         # never use the Moscow node
sudo warpalive ignore HEL --soft  # use it only after 3 minutes of search find nothing else
sudo warpalive unignore DME
sudo warpalive forget --stale 30d # drop endpoints tried but dead for 30 days
sudo warpalive forget --all
journalctl -fu warpalive
```

`sudo` is needed because the service keeps its state root-only
(DynamicUser). Ignore lists and forgets take effect in the running daemon at
its next search or check, no restart needed.

## How it decides

1. Accounts: two WARP accounts are registered on first run - `account.json`
   for the tunnel and `scan-account.json` for background scans, so a scan
   never disturbs the live tunnel's session.
2. Search, in order, stopping at the first acceptable endpoint:
   saved AmneziaWG endpoints -> AmneziaWG scan with warpscout's defaults ->
   `-gen-i1 quic|dns|stun|sip|random` (only if AmneziaWG got through nowhere)
   -> saved MASQUE endpoints -> `find-sni` + MASQUE scan. Nothing found:
   retry with backoff from 1 to 15 minutes.
3. Hard-ignored nodes are never used (and excluded from scans). Soft-ignored
   nodes are held back for the first 3 minutes of a search.
4. Health check: `cdn-cgi/trace` through the proxy every 30 s must say
   `warp=on`; 3 failures in a row, or the proxy process dying, start a new
   search without that endpoint.
5. In the background: the pool is topped up when fewer than 5 AmneziaWG
   endpoints work; while on MASQUE or a soft-ignored node, warpalive looks for a
   better AmneziaWG endpoint every 30 minutes and switches to it.

A profile is the protocol plus concrete obfuscation parameters
(Jc/Jmin/Jmax/I1, or the MASQUE SNI); each keeps at most 30 endpoints.

warpscout runs without `http_proxy`/`https_proxy` from the environment
(`--keep-proxy-env` keeps them), so its API calls go the same direct way as
its tunnels.

The SOCKS5 proxy has no authentication: keep `-l 127.0.0.1` unless the
network around it is trusted.
