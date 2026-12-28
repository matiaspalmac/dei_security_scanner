# Changelog

## [1.4.0] — 2026-12-28

Tested against live FXServer builds (recommended 38435, latest 38790, GTA V Enhanced early access)
with malicious sample resources, and against 70 legitimate resources for false positives: one CRITICAL
(the stock `runcode` resource, which reads `rcon_password`).

Known limit: during development the Enhanced server crashed twice shortly after a resource start. It did not
happen again in later runs and the cause is unknown. Try it on a staging server first if you run Enhanced.

### Fixed: malware that got through
- **Wildcard script entries were never scanned.** `server_scripts { 'server/*.lua' }` loaded files the
  scanner did not read. Files are now listed with `io.readdir`, for scanning and for the integrity
  baseline. Version 1.3.1 said this could not be done from Lua; that was wrong.
- **Blocking on start did not work on GTA V Enhanced.** A starting resource reports `loaded` there, not
  `starting`, and the scanner skipped it.
- `server_scripts 'file.lua'` (plural key, single string) runs on Enhanced and was ignored.
- Long lines were only matched on their first 8 KB, so code after padding was invisible. The whole line is
  now read in overlapping windows.
- Names written with escapes (`\x50\x65...`, `\80\101...`), `_G['lo'..'ad']`, aliased `load`, code pushed
  off screen with whitespace, block-comment decoys and dotfile scripts in the manifest are now detected.
- Known domains and IPs are matched on the whole file, comments included.
- Precompiled Lua bytecode is reported.

### Fixed: wrong or noisy results
- **State bag protection now identifies the writer.** It uses the handler's `source` argument, where 0 is the
  server. The `replicated` check added in 1.3.1 did not tell clients and the server apart. The 1.3.1 note about
  empty filters was also wrong: an empty string and `nil` behave the same.
- Reported line numbers were off in files with blank lines.
- One finding per rule and file, instead of one per matching line.
- `SaveResourceFile` with a `.lua` target is HIGH, not CRITICAL. It would have blocked qbx_core and ox_lib.
- Repeated Discord summaries are only sent when something changed. Messages cannot mention anyone, and file
  content cannot forge console lines.
- Removed an AWS shared address from the IP list and the unused `Config.Debug` option (use `Config.LogLevel`).

### Added
- The whole `monitor/resource` folder of txAdmin is watched, and its files are checked for infection markers at
  boot. An already infected txAdmin used to become the trusted baseline.
- New indicators: `bekJJ` and related keys, `txadmin:js_create`, dropper file names, security convars changed at
  runtime.
- `.github/scanner-test.lua`, behaviour tests that run in CI.

### Changed
- Scans yield by time spent (5 ms slices). Scanning the test set takes about 40% less time while reading more.
- Periodic scan every hour. Same alert at most once a day.

## [1.3.1] — 2026-09-04

Audited the scanner with the same checks it ships to everyone else. Six defects, one of them
introduced by the v1.3.0 intel sync itself.

### Fixed — silent failure modes
- **State-bag protection used an undocumented filter value.** `AddStateBagChangeHandler('', '', …)`
  passed empty strings where the documented "no filter" value is `nil`. The failure mode is silent:
  a handler that never fires is indistinguishable from a server with no state-bag abuse. Now `nil`.
- **State-bag protection could kick players for the server's own writes.** The handler acted on
  value size without checking `replicated`, but `GetPlayerFromStateBagName` identifies the bag's
  *owner*, not who wrote it. A legitimate large server-side write to `Player(src).state` (inventory
  or character sync) would have dropped that player. Now ignores server-originated changes.
- **`Fingerprint changed` alert would have errored.** v1.3.0's fingerprint change made the value a
  string while the alert still formatted it with `%u` — a crash in the critical-watch path, which is
  the single highest-signal detection the scanner has.

### Fixed — false assurance
- **The convar check reported "passed" for a file it structurally cannot read.** `LoadResourceFile`
  is resource-relative, so the server's own `server.cfg` — where a `setr mysql_connection_string`
  actually lives — is unreachable from a resource. It now reports exactly what it checked and states
  plainly that server.cfg was not checked and must be verified by hand.
- **Wildcard script includes get no integrity baseline.** A glob cannot be enumerated from Lua, so
  those files were silently absent from the baseline — and a wildcard include is precisely how an
  injected script gets loaded. The scanner now warns per-resource instead of leaving it looking
  covered.

### Fixed — availability
- **Scan cost was unbounded, and v1.3.0 made it worse.** `ScanFileContent` applies every pattern plus
  an entropy calculation per line with no yields, and a minified bundle is routinely a single line of
  several hundred KB. Adding `json` scanning in v1.3.0 brought `package-lock.json` into scope, which
  is commonly larger still. On one server thread, that is a hitch caused by the tool meant to protect
  the server. Added `Config.MaxScanFileBytes` (1 MB, larger files reported as **UNSCANNED**, never as
  clean), `Config.MaxScanLineBytes` (8 KB of any single line is matched), and periodic yielding on
  background scans. The `onResourceStarting` path deliberately does **not** yield — `CancelEvent()`
  must run in the same tick or the resource starts anyway.

### Hardened
- Integrity fingerprint is now `length:djb2` rather than djb2 alone. djb2 is a 32-bit non-crypto hash
  and the algorithm is public, so a modified file could be padded to preserve the digest; requiring
  the byte length to match as well removes the trivial padding attack. This is tamper evidence, not
  tamper proof, and is now documented as such.
- Convar names are escaped before being interpolated into Lua patterns. Current entries contain no
  magic characters, but a future one with `-` or `.` would have silently matched nothing.
- **The scanner no longer uses a wildcard in its own `shared_scripts`.** It warns about executable
  wildcard includes in other resources; it does not get to use one itself.
- Version fallback no longer hardcodes a stale version string.

## [1.3.0] — 2026-09-04

Intel sync with `fivem-security-audit` v1.2.0, plus a CI check that would have caught a whole
class of silent detection failures.

### Fixed
- **The third txAdmin injection point was not being watched.** The Blum/Warden family injects into
  `monitor/resource/cl_playerlist.lua` (`helpEmptyCode`, client-side RCE) as well as `sv_main.lua`
  (cloaking) and `sv_resources.lua` (server-side RCE). Only the latter two were in
  `Config.CriticalWatchFiles`.

### Added — detection
- Blum/Warden markers from the March 2026 C2 analysis: `installed_notices`, the known JJ-suffixed
  panel API keys as literals (`zXeAHJJ` alone was tied to ~2,765 infected servers), the
  `getPayloads` Socket.IO command, and the operator BTC/LTC/SOL wallet addresses.
- **npm supply chain.** `package.json` is now scanned (`json` extension added): `preinstall` /
  `postinstall` scripts, and dependencies pulled from git or tarball URLs, which bypass registry
  controls entirely. Install scripts are context-sensitive — real build tooling uses them.
- `Config.SensitiveConvars` extended to Discord bot tokens, whitelist tokens, webhooks, api keys
  and secrets. Widely-copied setup guides tell people to declare these with `setr`, which
  replicates the value to every client and makes it readable from the F8 console. A hit means the
  credential is already leaked and must be **rotated**, not merely re-declared.

### Deliberately not added
`registerServer` and `getServerPlayers` are part of the panel's Socket.IO command channel, but both
occur in legitimate playerlist and registration code. An IOC that fires on ordinary resources trains
the operator to ignore the scanner, which costs more than the detection is worth. The generic
JJ-suffix heuristic is context-sensitive for the same reason; the literal keys stay CRITICAL.

### Added — CI
- `.github/pattern-check.lua`, wired into the lint workflow. Lua patterns are compiled lazily, so a
  malformed one would previously have surfaced at runtime — inside a security scanner, on a live
  server, mid-scan. The check now validates that every pattern compiles, that none of them fire
  against a corpus of deliberately benign resource code, and that every IOC literal is actually
  reachable (domains are matched against a lowercased line, so an uppercase entry could never fire).
  166 patterns and literals covered.

## [1.2.0] — 2026-06-26

False-positive reduction without lowering real detection. Live runs were flagging legitimate code as CRITICAL/HIGH (e.g. `dei_multichar`/`oxmysql` reading `mysql_connection_string`, `mapmanager`'s `Start/StopResource`, `sessionmanager`'s own `host_lock.lua`).

### Added
- **Context-aware allowlist** (`config.lua`) — trusted resources are still fully scanned, but *heuristic* findings that are routinely benign in honest code are suppressed or downgraded for them:
  - `Config.TrustedResources` — known-good cfx base resources (sessionmanager, mapmanager, spawnmanager, chat, scoreboard, …) + `oxmysql`.
  - `Config.TrustedResourcePrefixes` — name prefixes to trust (`dei_` by default; the whole first-party ecosystem).
  - `Config.AllowList` — surgical per-resource (or `'*'`) description-pattern exceptions, even for untrusted resources.
  - `Config.ContextSensitivePatterns` — the heuristic detections eligible for suppression (StartResource/StopResource, mysql_connection_string, host_lock, sessionmanager reference, LoadResourceFile, entropy, generic hex, GetNative, txData-directory ref, etc.).
  - `Config.AllowlistMode` — `'suppress'` (drop, logged at DEBUG, counted) or `'downgrade'` (keep as LOW).
- **`dei_allowlist` command** — prints trusted resources, prefixes, explicit rules, and the session suppression count. `dei_status` now shows trust/suppression counters too.
- Suppression counters surfaced in the full-scan summary and at DEBUG, so nothing is hidden silently.

### Fixed
- **RCE-proximity false positives** — the split-line `PerformHttpRequest` + `load()` check now uses Lua frontier guards (`%f[%w_]load`), so `download()`, `upload()`, `reload()`, `preload()` no longer match while real `load(`/`loadstring(`/`assert(load(` still do.
- **Sensitive-convar read noise** — `Monitor.ScanConvarAccess` no longer alerts on trusted/known-good resources reading `mysql_connection_string`/`steam_webApiKey` (legitimate config access); `rcon_password`/`sv_licenseKey` reads still alert for everyone.

### Guarantee
Trust never blinds hard IOCs: malware domains/IPs, known-bad hashes, `helpCode`/`c:c`/`a:a`/`JohnsUrUncle`/`miauss`/`ggWP`/`X-TxAdmin-Token` markers, `txData/admins.json`, `os.execute`, the RCE-proximity backdoor, and the known-hex signatures fire even inside a trusted resource. When a watched txAdmin file actually changes, the allowlist is bypassed entirely for that re-scan.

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
