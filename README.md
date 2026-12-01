# WebRTC STUN/TURN Blocklist for AdGuard Home

Automatically downloads the public [Warpgate server feed](https://www.warpgate.io/servers.json), extracts advertised FQDNs from STUN and TURN records, deduplicates them, and publishes AdGuard Home-compatible DNS rules.

## What it does

- Runs once daily at 03:17 UTC using GitHub Actions (also supports manual runs).
- Reads `STUN(see_ip)`, `STUN(test_nat)`, and `TURN` sections.
- Extracts `fqns` (and tolerates `fqdn` / `hostname` variants).
- Validates and normalizes hostnames, removes duplicates, and sorts output.
- Publishes three rule lists:
  - `rules/webrtc-stun.txt`
  - `rules/webrtc-turn.txt`
  - `rules/webrtc-all.txt`
- Publishes the same files through GitHub Pages, plus generation statistics.

## Important limitations

**This is a DNS-domain list, not a complete WebRTC firewall.**

- AdGuard Home can block hostnames that clients resolve through it.
- Records that contain only IP addresses are intentionally omitted; AdGuard DNS rules cannot block a raw IP/port tuple.
- A client using another DNS resolver, DNS-over-HTTPS outside your AdGuard Home, a cached IP, or a hard-coded IP may bypass DNS blocking.
- This list does not block UDP/TCP ports such as 3478 or 5349. Use a router firewall for IP/port enforcement.
- Blocking STUN/TURN domains can break video calls, voice calls, browser meetings, games, and peer-to-peer applications.
- The feed is a public monitoring list, not a guarantee that every listed endpoint is malicious or used only for WebRTC. Review the output and maintain allowlists as needed.

The generator refuses to overwrite rules if the source returns no valid FQDNs. This helps avoid accidentally publishing empty lists after an upstream schema or availability problem.

## Install

1. Create a public GitHub repository, for example `webrtc-blocklist`.
2. Upload the contents of this project to the repository's default branch (usually `main`).
3. In GitHub, open **Settings → Actions → General → Workflow permissions** and allow workflows to have read and write permissions.
4. Open **Settings → Pages**. Set the build/deployment source to **GitHub Actions**.
5. Open **Actions → Update WebRTC blocklists → Run workflow** for the first generation.
6. Wait for the workflow to finish successfully.

The scheduled workflow runs daily at 03:17 UTC. GitHub scheduled jobs can start later than the exact cron time during periods of load. Manual execution is available from the Actions tab.

## AdGuard Home subscription URLs

Replace `YOUR_GITHUB_USER` and `YOUR_REPO` with your actual GitHub account and repository names.

### GitHub Raw

```text
https://raw.githubusercontent.com/YOUR_GITHUB_USER/YOUR_REPO/main/rules/webrtc-all.txt
https://raw.githubusercontent.com/YOUR_GITHUB_USER/YOUR_REPO/main/rules/webrtc-stun.txt
https://raw.githubusercontent.com/YOUR_GITHUB_USER/YOUR_REPO/main/rules/webrtc-turn.txt
```

### GitHub Pages

After Pages has been deployed, use:

```text
https://YOUR_GITHUB_USER.github.io/YOUR_REPO/rules/webrtc-all.txt
https://YOUR_GITHUB_USER.github.io/YOUR_REPO/rules/webrtc-stun.txt
https://YOUR_GITHUB_USER.github.io/YOUR_REPO/rules/webrtc-turn.txt
```

In AdGuard Home: **Filters → DNS blocklists → Add blocklist → Add a custom list**, paste one URL, and save. Start with `webrtc-all.txt` only; do not add all three because the combined list already includes both categories.

## Local test

Python 3.9+ is sufficient; there are no third-party dependencies.

```bash
python scripts/generate.py
```

To test against a saved JSON fixture:

```bash
python scripts/generate.py --input sample-servers.json
```

## Data source details

The upstream feed groups records by service, address family, and transport. Each list item may itself be a group containing one or more server records. This script recursively walks those groups and extracts domain names from `fqns`. See the [Warpgate netstats page](https://www.warpgate.io/netstats.html) for the source's field descriptions and update behavior.

## License

MIT. The upstream data remains subject to its own terms and availability.
