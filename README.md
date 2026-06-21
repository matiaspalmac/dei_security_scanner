# dei_security_scanner

Dei Ecosystem — Runtime Security Scanner

## Features
- Backdoor detection across all running resources (60+ malware patterns, 50+ C2 domains/IPs)
- Full-file RCE proximity detection (PerformHttpRequest + load() across lines)
- NUI / web-asset call-home scanning (WebSocket, iframe, getUserMedia, serviceWorker)
- File integrity monitoring with hash comparison + known-bad hash list
- Critical-file watch for txAdmin `monitor/` (Blum/Warden injection target)
- Active state-bag crash protection (oversized / flood → drop abuser)
- Convar protection against unauthorized changes
- Threat alerting via server console and Discord webhooks
- Configurable scan intervals and sensitivity levels

## Pairs with fivem-security-audit

This runtime scanner is the live counterpart to the **[fivem-security-audit](https://github.com/matiaspalmac/fivem-security-audit)** static skill. They share the same 2025-2026 threat intel (Cipher, Blum/Warden families, C2 domains/IPs, supply-chain markers) and complement each other:

- **fivem-security-audit** — static, pre-deployment. Reads code in review; catches issues before they ship.
- **dei_security_scanner** — runtime, in-server. Catches what is injected *after* boot — other resources' HTTP at runtime, files written post-start, txAdmin tampering — and blocks malicious resources on `onResourceStarting`.

Run the static audit before deploying a resource; keep the scanner running to catch anything that slips in later.

## Notes
- **Escrow-aware:** escrow-protected (`.fxap`) resources can't be read; the scanner reports them as unscanned rather than falsely clean. Audit the unencrypted vendor copy with `fivem-security-audit` instead.
- **RedM:** works on `rdr3` resources too — scanning is game-agnostic (Lua/JS pattern + integrity).

## Dependencies
- None (standalone server-side resource)

## Installation
1. Add `ensure dei_security_scanner` to server.cfg
2. Configure `config.lua` with your webhook URLs and scan preferences

## Configuration
See `config.lua` for all options including scan frequency, alert thresholds, and webhook settings.
