# dei_security_scanner

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://opensource.org/licenses/MIT)

A runtime security scanner that runs inside your FiveM server. A static review catches problems before you deploy; this catches what shows up after boot. Other resources making HTTP calls, files written at runtime, txAdmin getting tampered with. Drop it in, it watches everything and blocks malicious resources as they start.

## What it does

- Scans every running resource against about 200 malware patterns, domains and IPs
- Spots remote code execution even when the fetch and the `load()` are split across lines
- Reads NUI and web assets for call-home behaviour (WebSocket, iframes, microphone access)
- Reads what a resource really ships: wildcard entries, undeclared script files and dotfiles included
- Hashes files at boot and re-checks them, so runtime injection gets flagged
- Watches txAdmin's whole `monitor/resource/` folder, new files included, the spot the Blum and Warden families inject into
- Blocks a malicious resource on `onResourceStarting` before it can run
- Stops state-bag crash floods and drops the player who wrote them, never the owner of the bag
- Alerts to the server console and a Discord webhook, sorted by severity
- Context-aware allowlist: known-good cfx base resources (sessionmanager, mapmanager, oxmysql) and the first-party `dei_*` ecosystem don't trip on their own legitimate code, while every hard indicator of compromise still fires

## False positives

Heuristic patterns (reading `mysql_connection_string`, calling `StartResource`, sessionmanager's own `host_lock.lua`, high entropy, …) are real malware tells but also show up in honest code. The scanner keeps them, but treats a configurable set of **trusted resources** as known-good: for those, heuristic hits are suppressed (or downgraded — see `Config.AllowlistMode`) instead of screaming CRITICAL. Trust never silences hard IOCs — malware domains/IPs, known-bad hashes, `helpCode`/`c:c`/`JohnsUrUncle`/`miauss` backdoor markers, `txData/admins.json`, RCE proximity, `os.execute`, and friends fire regardless, even inside a trusted resource (that is exactly the supply-chain case). When a watched txAdmin file actually changes, the allowlist is bypassed for a full re-scan.

Tune it in `config.lua`:

- `Config.TrustedResources` — explicit known-good resource names (cfx base + oxmysql by default)
- `Config.TrustedResourcePrefixes` — name prefixes to trust (`dei_` by default)
- `Config.AllowList` — surgical per-resource exceptions (matched against finding descriptions)
- `Config.AllowlistMode` — `'suppress'` (drop, logged at DEBUG) or `'downgrade'` (keep as LOW)

Run `dei_allowlist` in the server console to see what's trusted and how many findings were suppressed this session; `dei_status` shows the same counters. Suppressed findings are logged at DEBUG (`Config.LogLevel = 'DEBUG'`) so nothing is hidden silently.

## Install

1. Drop the folder in your resources
2. `ensure dei_security_scanner` in `server.cfg`
3. Set your webhook and preferences in `config.lua`

No dependencies. Standalone, server-side only. Tested on FXServer 38435 (recommended), 38790 (latest) and the
GTA V Enhanced early access server.

Listing files needs FXServer from December 2024 or later. On older builds the scanner falls back to the files the
manifest names one by one, and warns about the rest.

## Good to know

Escrow-protected (`.fxap`) resources can't be read by anyone, so the scanner reports them as unscanned rather than pretending they're clean. Audit the unencrypted copy before you buy. Works on RedM too; scanning is game-agnostic.

A scanner is one layer. It matches known tricks, so new or carefully hidden code can pass. A clean result means nothing
known was found, not that the resource is safe.

## Commands (server console only)

| Command | Does |
|---------|------|
| `dei_scan [resource]` | Full scan, or scan one resource |
| `dei_integrity` | Re-verify file hashes against the baseline |
| `dei_convars` | Check for sensitive convars exposed via `setr` |
| `dei_status` | Scanner state + suppression counters |
| `dei_allowlist` | List trusted resources & suppression config |
| `dei_snapshot` | Rebuild the integrity baseline |
| `dei_flush` | Flush the log buffer to `scanner_log.json` |
| `dei_help` | Command list |

## The toolkit

| Stage | Tool |
|-------|------|
| Build | [fivem-resource-builder](https://github.com/matiaspalmac/fivem-resource-builder) |
| Audit | [fivem-security-audit](https://github.com/matiaspalmac/fivem-security-audit) |
| Protect | **dei_security_scanner** |

Build it secure, audit the diff before you deploy, run the scanner so anything injected later gets caught. The three share the same threat intel.

## License

MIT
