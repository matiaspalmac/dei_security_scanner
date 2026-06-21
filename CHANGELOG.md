# Changelog

## [1.1.0] — 2026-06-21

Threat-intel refresh aligned with the `fivem-security-audit` static skill (2025-2026 data).

### Added
- **Blum/Warden family IOCs** — full replicator domain set from ImJer's `iocs/domains.txt` (~27 domains incl. `warden-panel.me`, `blum-panel.com`, `9ns1.com`, `fivems.lt`, `jking.lt`, `5mscripts.net`, `flowleakz.org`, `gfxpanel.org`, `spacedev.fr`, `z1lly.org`, …) plus `spectre.sbs`.
- **Extra Cipher markers** — `Enchanced_Tabs` (sic), `helperServer`, `d0g3` obfuscator, `Inject(` (from fivemantivirus / FiveMCipherScanner).
- **Known C2 IP blocklist** (`Config.MaliciousIPs`) — `185.87.23.198`, `185.80.128.35/36`, `185.80.130.168`, `13.248.213.45`; scanned per line.
- **New malware patterns** — `X-TxAdmin-Token` hijack, `GlobalState.miauss`/`ggWP` beacons, `JohnsUrUncle` backdoor admin, `helpEmptyCode`, `RESOURCE_EXCLUDE`/`isExcludedResource`/`onServerResourceFail` cloaking, `decompressFromUTF16` (LZString/JScrambler), `String.fromCharCode(a[i]^k)` XOR dropper, `*_builder.js` / `babel_config.js` build-pipeline targets.
- **Critical-file integrity watch** (`Config.CriticalWatchFiles`) — hashes txAdmin `monitor/resource/sv_main.lua` and `sv_resources.lua` even though `monitor` is whitelisted, closing the Blum/Warden injection blind spot. Change → CRITICAL alert + targeted re-scan, with no entropy false positives on txAdmin's legitimate bundle.

### Consolidated from the wider tool landscape
Surveyed Lua-FiveM-Malware-Guard, AntiStateBagCrasher, KRONOX Backdoor-Check, ZeroTrust-Code-Injection-Detection, iDevScanner, fivemantivirus and folded in their best ideas:
- **Active state-bag crash protection** (`server/protection.lua`, from AntiStateBagCrasher) — global `AddStateBagChangeHandler` rejects oversized values and per-source floods, drops the abuser. Complements `rateLimiter_stateBag_*` convars.
- **Full-file RCE proximity** (from ZeroTrust) — flags `PerformHttpRequest` + `load()/loadstring()` anywhere in the same file, catching split-line evasion that single-line patterns miss.
- **NUI call-home scanning** (from iDevScanner) — `.html/.htm` now scanned for `new WebSocket`, `navigator.mediaDevices`, `top.citFrames`, `serviceWorker.register`, external `<iframe src>`.
- **LOLBin/downloader patterns** (from Lua-Malware-Guard command blacklists) — powershell, certutil, bitsadmin, Invoke-WebRequest, `io.popen + curl/wget`.
- **Known-bad file hash list** (`Config.KnownBadHashes`, from KRONOX) — exact djb2 match → instant CRITICAL; extensible.
- **Native-invoke evasion** — `GetNative`, `InvokeNative2`, `InvokeFunctionReference` patterns (malware calls natives by hash to dodge name-based scanning).
- **Escrow-aware** — resources whose declared scripts are unreadable (`.fxap`) are reported as unscanned, not falsely clean. Works on RedM (rdr3) too (game-agnostic).

### Notes
- Complements the static `fivem-security-audit` skill: static catches issues in review, this catches what is injected at runtime.
- Cross-resource global function wrapping (Lua-Malware-Guard's core trick) is intentionally NOT used: in FiveM each resource has its own Lua state, so a separate resource cannot hook another's `os.execute`/`load`. We rely on static scan + integrity + active state-bag mitigation instead.
