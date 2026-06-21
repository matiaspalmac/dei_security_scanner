# dei_security_scanner

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://opensource.org/licenses/MIT)

A runtime security scanner that runs inside your FiveM server. A static review catches problems before you deploy; this catches what shows up after boot. Other resources making HTTP calls, files written at runtime, txAdmin getting tampered with. Drop it in, it watches everything and blocks malicious resources as they start.

## What it does

- Scans every running resource against 60+ malware patterns and 50+ known C2 domains and IPs
- Spots remote code execution even when the fetch and the `load()` are split across lines
- Reads NUI and web assets for call-home behaviour (WebSocket, iframes, microphone access)
- Hashes files at boot and re-checks them, so runtime injection gets flagged
- Watches txAdmin's `monitor/` files directly, the spot the Blum and Warden families inject into
- Blocks a malicious resource on `onResourceStarting` before it can run
- Stops state-bag crash floods and drops the player behind them
- Alerts to the server console and a Discord webhook, sorted by severity

## Install

1. Drop the folder in your resources
2. `ensure dei_security_scanner` in `server.cfg`
3. Set your webhook and preferences in `config.lua`

No dependencies. Standalone, server-side only.

## Good to know

Escrow-protected (`.fxap`) resources can't be read by anyone, so the scanner reports them as unscanned rather than pretending they're clean. Audit the unencrypted copy before you buy. Works on RedM too; scanning is game-agnostic.

## The toolkit

| Stage | Tool |
|-------|------|
| Build | [fivem-resource-builder](https://github.com/matiaspalmac/fivem-resource-builder) |
| Audit | [fivem-security-audit](https://github.com/matiaspalmac/fivem-security-audit) |
| Protect | **dei_security_scanner** |

Build it secure, audit the diff before you deploy, run the scanner so anything injected later gets caught. The three share the same threat intel.

## License

MIT
