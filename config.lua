Config = {}

-------------------------------------------------------------------------------
-- General
-------------------------------------------------------------------------------
Config.ScanOnStart = true                   -- Full scan when scanner resource starts
Config.ScanOnResourceStart = true           -- Scan each resource as it starts
Config.BlockMaliciousResources = true       -- CancelEvent() on onResourceStarting if malware found
Config.PeriodicScanInterval = 3600          -- Seconds between periodic full scans (0 = disabled). Changed files are re-scanned by the integrity check, not here
Config.IntegrityCheckInterval = 60          -- Seconds between integrity checks (0 = disabled)

-------------------------------------------------------------------------------
-- Resources to skip (never scan these)
-------------------------------------------------------------------------------
Config.WhitelistedResources = {
    ['dei_security_scanner'] = true,
    ['monitor'] = true,                     -- txAdmin monitor
}

-------------------------------------------------------------------------------
-- txAdmin's monitor resource is whitelisted from normal scanning because its own
-- code trips the heuristics. The Blum/Warden family injects there, so everything
-- under this directory is watched separately: any change or new file at runtime
-- is CRITICAL, and so is a marker already present when the scanner starts.
-------------------------------------------------------------------------------
Config.CriticalWatch = { resource = 'monitor', dir = 'resource' }

-- None of these strings exist in txAdmin's source (checked against v8.1.3).
Config.CriticalWatchMarkers = {
    'helpEmptyCode',                        -- client-side RCE (cl_playerlist.lua)
    'onServerResourceFail',                 -- server-side RCE (sv_resources.lua)
    'RESOURCE_EXCLUDE',                     -- resource cloaking (sv_main.lua)
    'isExcludedResource',
    'txadmin:js_create',
    'JohnsUrUncle',                         -- backdoor admin account
}

-------------------------------------------------------------------------------
-- Trust / context-awareness (false-positive suppression)
--
-- Trusted resources are STILL scanned (a supply-chain backdoor injected into a
-- base/known-good resource must be caught), but *heuristic* findings that are
-- routinely benign in legitimate code (see Config.ContextSensitivePatterns) are
-- suppressed or downgraded for them. HARD indicators of compromise (malicious
-- domains/IPs, known-bad hashes, helpCode/c:c backdoor events, JohnsUrUncle,
-- GlobalState.miauss/ggWP, X-TxAdmin-Token, txData/admins.json, RCE proximity,
-- os.execute, etc.) ALWAYS fire — trust never blinds those. This removes the
-- noise from cfx base resources (sessionmanager's own host_lock.lua, mapmanager's
-- Start/StopResource, oxmysql reading mysql_connection_string) without lowering
-- real detection.
-------------------------------------------------------------------------------
Config.TrustedResources = {
    -- Cfx base resources (ship with FXServer / txAdmin)
    ['sessionmanager'] = true,
    ['sessionmanager-rdr3'] = true,
    ['mapmanager'] = true,
    ['spawnmanager'] = true,
    ['baseevents'] = true,
    ['basic-gamemode'] = true,
    ['chat'] = true,
    ['chat-theme-gtao'] = true,
    ['hardcap'] = true,
    ['rconlog'] = true,
    ['scoreboard'] = true,
    ['playernames'] = true,
    ['fivem'] = true,
    ['fivem-awesome1'] = true,
    ['fivem-map-skater'] = true,
    ['fivem-map-hipster'] = true,
    ['gameInit'] = true,
    ['runcode'] = true,
    ['yarn'] = true,                        -- cfx build tooling; Blum also hides under these two names
    ['webpack'] = true,
    -- Ubiquitous infrastructure that legitimately touches sensitive surfaces
    ['oxmysql'] = true,                     -- reads mysql_connection_string by design
}

-- Any resource whose name starts with one of these prefixes is trusted.
-- The whole dei_* ecosystem is first-party and known-good.
Config.TrustedResourcePrefixes = {
    'dei_',
}

-- What to do with a context-sensitive heuristic finding in a TRUSTED resource:
--   'suppress'  → drop it (logged at DEBUG, counted in the summary)
--   'downgrade' → keep it but lower the severity to LOW (audit trail, no alarm)
Config.AllowlistMode = 'suppress'

-- Explicit per-resource allowlist. Keys are resource names (or '*' for global);
-- values are a list of Lua patterns matched against a finding's description. A
-- match suppresses that finding for that resource — even if the resource is not
-- in Config.TrustedResources. Use this for surgical, audited exceptions.
Config.AllowList = {
    -- ['some_vendor_script'] = { 'StartResource', 'LoadResourceFile' },
    -- ['*'] = { 'High Shannon entropy' },   -- (not recommended globally)
}

-- Heuristic / easily-false-positive detections. In a trusted resource these are
-- suppressed/downgraded per Config.AllowlistMode. Matched (Lua patterns) against
-- the finding description. HARD IOCs are deliberately NOT listed here.
Config.ContextSensitivePatterns = {
    'StartResource',
    'StopResource',
    'mysql_connection_string',
    'host_lock',                            -- sessionmanager ships host_lock.lua
    'Reference to sessionmanager',
    'Reference to %[system%]',
    'Reference to %[builders%]',
    'LoadResourceFile',
    'GetNumResources',
    'hardware token access',                -- the MEDIUM GetPlayerToken finding only
    'io%.open in write',
    'txData directory reference',           -- not txData/admins.json (that stays CRITICAL)
    'GetNative%(',
    'InvokeNative2',
    'InvokeFunctionReference',
    '_builder%.js',
    'babel_config',
    'decompressFromUTF16',
    'High Shannon entropy',
    'Long hex%-encoded string',             -- generic; known hex signatures still fire
    'possible Blum/Warden panel key',       -- generic JJ heuristic; literal keys stay CRITICAL
    'npm install script',                   -- legitimate build tooling uses these
}

-------------------------------------------------------------------------------
-- File extensions to scan
-------------------------------------------------------------------------------
Config.ScannableExtensions = {
    ['lua'] = true,
    ['js'] = true,
    ['mjs'] = true,
    ['cjs'] = true,
    ['ts'] = true,
    ['html'] = true,    -- NUI call-home / iframe / WebSocket C2
    ['htm'] = true,
    ['json'] = true,    -- package.json install scripts / dependency URLs (locales are inert here)
}

-------------------------------------------------------------------------------
-- Known-bad file hashes (djb2 of full file content). Exact match → instant
-- CRITICAL. Extend with hashes of confirmed backdoor files you encounter.
-- Format: [hash] = 'label'
-------------------------------------------------------------------------------
Config.KnownBadHashes = {
    -- [123456789] = 'Cipher loader host_lock.lua',
}

-------------------------------------------------------------------------------
-- Known malicious domains
-------------------------------------------------------------------------------
Config.MaliciousDomains = {
    'cipher-panel.me',
    'ciphercheats.com',
    'blum-panel.me',
    'warden-panel.me',                      -- Blum Panel rename (2025-2026)
    '9ns1.com',                             -- Blum/Warden C2
    '2ns3.net',                             -- Blum/Warden fallback
    'giithub.net',                          -- github typosquat (Blum/Warden)
    'fivems.lt',                            -- Blum/Warden distribution
    'jking.lt',                             -- Blum/Warden
    'gfxpanel.org',                         -- GFX Panel (sister product)
    'kutingplays.com',                      -- GFX Panel
    -- Blum/Warden replicator IOC set (ImJer iocs/domains.txt)
    'blum-panel.com',
    '0xchitado.com',
    '2312321321321213.com',
    '5mscripts.net',
    'bhlool.com',
    'bybonvieux.com',
    'fivemgtax.com',
    'flowleakz.org',
    'iwantaticket.org',
    'l00x.org',
    'monloox.com',
    'noanimeisgay.com',
    'ryenz.net',
    'spacedev.fr',
    'trezz.org',
    'z1lly.org',
    '2nit32.com',
    'useer.it.com',
    'wsichkidolu.com',
    'fivehub-panel.site',
    'fivehub.xyz',
    'keyx.club',
    'dark-utilities.xyz',
    'ketamin.cc',
    'admin-panel.sbs',
    'spectre.sbs',
    'malware-panel.io',
    'docsfivem.com',
    'thedreamoffivem.com',
    'rpserveur.fr',
    'pqzskjptss.shop',
    'abxcgraovp.pics',
    'sayebrouhk.com',
}

-------------------------------------------------------------------------------
-- Known C2 IP addresses (substring match against URLs / socket targets)
-------------------------------------------------------------------------------
Config.MaliciousIPs = {
    '185.87.23.198',                        -- Blum/Warden origin C2
    '185.80.128.35',                        -- Blum/Warden resource hosting
    '185.80.128.36',                        -- Blum/Warden staging
    '185.80.130.168',                       -- GFX Panel
}

-------------------------------------------------------------------------------
-- Suspicious URL patterns (Lua patterns)
-------------------------------------------------------------------------------
Config.SuspiciousURLPatterns = {
    '/i%?to=',                              -- Cipher Panel URL pattern
    '/api%.php%?key=',                      -- Common RAT panel pattern
    'bit%.ly/',                             -- URL shorteners
    'tinyurl%.com/',
    'api%.telegram%.org/bot',               -- Telegram bot exfiltration
}

-------------------------------------------------------------------------------
-- CRITICAL patterns — almost always malicious
-- Each entry: { pattern = "lua pattern", description = "...", severity = "CRITICAL"|"HIGH"|"MEDIUM" }
-------------------------------------------------------------------------------
Config.MalwarePatterns = {
    -- RCE backdoors
    {
        pattern = 'PerformHttpRequest.*%f[%w_.:]load%s*%(',
        description = 'PerformHttpRequest + load() — remote code execution backdoor',
        severity = 'CRITICAL',
    },
    {
        pattern = 'PerformHttpRequest.*loadstring%s*%(',
        description = 'PerformHttpRequest + loadstring() — remote code execution backdoor',
        severity = 'CRITICAL',
    },
    {
        pattern = 'PerformHttpRequest.*assert%s*%(%s*load',
        description = 'PerformHttpRequest + assert(load()) — remote code execution backdoor',
        severity = 'CRITICAL',
    },
    {
        pattern = 'pcall%s*%(%s*load%s*%(',
        description = 'pcall(load()) — dynamic code execution (likely backdoor)',
        severity = 'CRITICAL',
    },
    {
        pattern = 'pcall%s*%(%s*loadstring%s*%(',
        description = 'pcall(loadstring()) — dynamic code execution (likely backdoor)',
        severity = 'CRITICAL',
    },

    -- Obfuscation
    {
        pattern = '_G%s*%[%s*["\']PerformHttpRequest["\']%s*%]',
        description = '_G["PerformHttpRequest"] — bracket notation evasion',
        severity = 'CRITICAL',
    },
    {
        pattern = '_G%s*%[%s*["\']load["\']%s*%]',
        description = '_G["load"] — bracket notation evasion for code execution',
        severity = 'CRITICAL',
    },
    {
        pattern = '_G%s*%[%s*["\']loadstring["\']%s*%]',
        description = '_G["loadstring"] — bracket notation evasion for code execution',
        severity = 'CRITICAL',
    },
    {
        pattern = '_G%s*%[%s*["\']ExecuteCommand["\']%s*%]',
        description = '_G["ExecuteCommand"] — bracket notation evasion for command injection',
        severity = 'CRITICAL',
    },

    {
        pattern = '%f[%w_]_[GE]N?V?%s*%[%s*["\'][^"\']*["\']%s*%.%.',
        description = 'Global looked up by a concatenated name — evasion of name-based detection',
        severity = 'HIGH',
    },

    {
        pattern = '%f[%w_]_[GE]N?V?%.load%w*%s*%(',
        description = '_G.load() — indirect dynamic execution, evades checks for load()',
        severity = 'HIGH',
    },
    {
        pattern = '=%s*load%s*;?%s*$',
        description = 'load() assigned to another name — dynamic execution under an alias',
        severity = 'HIGH',
    },

    -- OS-level (no legitimate FiveM use)
    {
        pattern = 'os%.execute%s*%(',
        description = 'os.execute() — system command execution (never legitimate in FiveM)',
        severity = 'CRITICAL',
    },
    {
        pattern = 'io%.popen%s*%(',
        description = 'io.popen() — system command execution with output capture',
        severity = 'CRITICAL',
    },

    -- Known backdoor events
    {
        pattern = "['\"]helpCode['\"]",
        description = "Event 'helpCode' — known Cipher Panel backdoor marker",
        severity = 'CRITICAL',
    },
    {
        pattern = "RegisterNetEvent%s*%(%s*['\"]c:c['\"]",
        description = "Net event 'c:c' — known backdoor reconnaissance event",
        severity = 'CRITICAL',
    },
    {
        pattern = "RegisterNetEvent%s*%(%s*['\"]a:a['\"]",
        description = "Net event 'a:a' — known backdoor RCE event",
        severity = 'CRITICAL',
    },

    -- Credential theft
    {
        pattern = "GetConvar%s*%(%s*['\"]rcon_password['\"]",
        description = 'GetConvar("rcon_password") — RCON password theft attempt',
        severity = 'CRITICAL',
    },
    {
        pattern = "GetConvar%s*%(%s*['\"]sv_licenseKey['\"]",
        description = 'GetConvar("sv_licenseKey") — CFX license key theft attempt',
        severity = 'CRITICAL',
    },

    -- Token grabbers
    {
        pattern = 'GetPlayerToken%s*%(.*PerformHttpRequest',
        description = 'GetPlayerToken + PerformHttpRequest — hardware token exfiltration',
        severity = 'CRITICAL',
    },
    {
        pattern = 'txData/admins%.json',
        description = 'txData/admins.json access — txAdmin credential theft attempt',
        severity = 'CRITICAL',
    },
    {
        pattern = 'txData',
        description = 'txData directory reference — possible txAdmin data access',
        severity = 'HIGH',
    },

    -- File manipulation
    {
        pattern = 'SaveResourceFile%s*%(.*%.lua',
        description = 'SaveResourceFile writing a .lua file — potential code injection',
        severity = 'HIGH',
    },

    -- Supply chain indicators
    {
        pattern = 'sessionmanager',
        description = 'Reference to sessionmanager resource — supply chain attack indicator',
        severity = 'HIGH',
    },
    {
        pattern = '%[system%]',
        description = 'Reference to [system] directory — possible system resource tampering',
        severity = 'HIGH',
    },
    {
        pattern = '%[builders%]',
        description = 'Reference to [builders] directory — possible JS injection',
        severity = 'HIGH',
    },
    {
        pattern = 'host_lock%.lua',
        description = 'Reference to host_lock.lua — known Cipher Panel injection target',
        severity = 'CRITICAL',
    },

    -- HIGH severity patterns
    {
        pattern = 'io%.open%s*%(.+["\'][wa]',
        description = 'io.open in write/append mode — file system manipulation',
        severity = 'HIGH',
    },
    {
        pattern = "GetConvar%s*%(%s*['\"]mysql_connection_string['\"]",
        description = 'GetConvar("mysql_connection_string") — database credential access',
        severity = 'HIGH',
    },
    {
        pattern = 'debug%.sethook',
        description = 'debug.sethook — execution monitoring (anti-debug or introspection)',
        severity = 'HIGH',
    },
    {
        pattern = 'debug%.setupvalue',
        description = 'debug.setupvalue — runtime code modification',
        severity = 'HIGH',
    },
    {
        pattern = 'StartResource%s*%(',
        description = 'StartResource — dynamic resource manipulation',
        severity = 'HIGH',
    },
    {
        pattern = 'StopResource%s*%(',
        description = 'StopResource — dynamic resource manipulation',
        severity = 'HIGH',
    },
    {
        pattern = 'ExecuteCommand%s*%(%s*["\']add_ace',
        description = 'ExecuteCommand("add_ace") — ACE permission escalation',
        severity = 'HIGH',
    },
    {
        pattern = 'ExecuteCommand%s*%(%s*["\']add_principal',
        description = 'ExecuteCommand("add_principal") — principal escalation',
        severity = 'HIGH',
    },

    -- Blum / Warden family markers (2025-2026)
    {
        pattern = 'X%-TxAdmin%-Token',
        description = 'X-TxAdmin-Token reference — txAdmin session hijack (Blum/Warden)',
        severity = 'CRITICAL',
    },
    {
        pattern = 'GlobalState%.miauss',
        description = 'GlobalState.miauss — Blum dropper active beacon',
        severity = 'CRITICAL',
    },
    {
        pattern = 'GlobalState%.ggWP',
        description = 'GlobalState.ggWP — Blum/Warden replicator active beacon',
        severity = 'CRITICAL',
    },
    {
        pattern = 'miausas',
        description = 'miausas — Blum dropper mutex / operator handle',
        severity = 'CRITICAL',
    },
    {
        pattern = 'txadmin:js_create',
        description = 'txadmin:js_create — Blum/Warden txAdmin backdoor event',
        severity = 'CRITICAL',
    },
    {
        pattern = 'JohnsUrUncle',
        description = 'JohnsUrUncle — known Blum/Warden backdoor admin account',
        severity = 'CRITICAL',
    },
    {
        pattern = 'helpEmptyCode',
        description = "Marker 'helpEmptyCode' — Warden backdoor signature",
        severity = 'CRITICAL',
    },
    {
        pattern = 'RESOURCE_EXCLUDE',
        description = 'RESOURCE_EXCLUDE — txAdmin resource cloaking (Blum/Warden)',
        severity = 'HIGH',
    },
    {
        pattern = 'isExcludedResource',
        description = 'isExcludedResource — txAdmin resource cloaking helper',
        severity = 'HIGH',
    },
    {
        pattern = 'onServerResourceFail',
        description = 'onServerResourceFail hook — Warden cloaking/persistence',
        severity = 'HIGH',
    },
    {
        pattern = 'installed_notices',
        description = 'installed_notices — Blum/Warden obfuscation artifact',
        severity = 'HIGH',
    },
    -- npm supply chain. A resource with a React/Vite NUI ships a package.json, and
    -- install-time scripts are the most abused npm vector. Context-sensitive: real
    -- build tooling uses these legitimately, so trusted resources suppress it.
    {
        pattern = '"preinstall"%s*:',
        description = 'npm install script (preinstall) — runs code at dependency install time',
        severity = 'MEDIUM',
    },
    {
        pattern = '"postinstall"%s*:',
        description = 'npm install script (postinstall) — runs code at dependency install time',
        severity = 'MEDIUM',
    },
    -- A dependency pulled from outside the registry bypasses every registry control.
    {
        pattern = '"[%w@/%-%.]+"%s*:%s*"git%+?[%w%+]*://',
        description = 'npm dependency from a git URL — bypasses registry controls',
        severity = 'HIGH',
    },
    {
        pattern = '"[%w@/%-%.]+"%s*:%s*"https?://[^"]+%.tgz"',
        description = 'npm dependency from a tarball URL — bypasses registry controls',
        severity = 'HIGH',
    },
    -- Blum/Warden panel API keys. The operator issues per-customer keys with a JJ
    -- suffix; the largest (zXeAHJJ) was tied to ~2,765 infected servers. Listed
    -- literally — an exact key match has no legitimate explanation.
    {
        pattern = 'zXeAHJJ',
        description = 'Blum/Warden panel API key (zXeAHJJ — largest known customer)',
        severity = 'CRITICAL',
    },
    { pattern = 'devJJ',    description = 'Blum/Warden panel API key (devJJ)',    severity = 'CRITICAL' },
    { pattern = 'bekJJ',    description = 'Blum/Warden panel API key (bekJJ)',    severity = 'CRITICAL' },
    { pattern = 'nullJJ',   description = 'Blum/Warden panel API key (nullJJ)',   severity = 'CRITICAL' },
    { pattern = 'qwertyJJ', description = 'Blum/Warden panel API key (qwertyJJ)', severity = 'CRITICAL' },
    { pattern = 'bertJJ',   description = 'Blum/Warden panel API key (bertJJ)',   severity = 'CRITICAL' },
    { pattern = 'miaussJJ', description = 'Blum/Warden panel API key (miaussJJ)', severity = 'CRITICAL' },
    -- Generic form for unseen key variants. Heuristic, so it is context-sensitive:
    -- a quoted 3+ char token ending in JJ. Suppressed in trusted resources.
    {
        pattern = '["\']%w%w%w+JJ["\']',
        description = 'JJ-suffixed key literal — possible Blum/Warden panel key',
        severity = 'HIGH',
    },
    {
        pattern = 'https?://[^"\'%s]+/%w%w%w+JJ%f[^%w]',
        description = 'URL ending in a JJ-suffixed key — possible Blum/Warden panel key',
        severity = 'HIGH',
    },
    -- Socket.IO command channel used to drive an infected server. Only the
    -- unambiguous name is flagged: 'registerServer' and 'getServerPlayers' also
    -- occur in legitimate playerlist/registration code, so they are NOT listed.
    {
        pattern = '["\']getPayloads["\']',
        description = "Socket.IO event 'getPayloads' — Blum/Warden payload fetch",
        severity = 'HIGH',
    },
    -- Attacker payment addresses, seen embedded in panel bundles.
    {
        pattern = 'bc1q2wd7y6cp5dukcj3krs8rgpysa9ere0rdre7hhj',
        description = 'Blum/Warden operator BTC wallet',
        severity = 'CRITICAL',
    },
    {
        pattern = 'LSxKJm6SpdExCACUcFTUADcvZgea65AaWo',
        description = 'Blum/Warden operator LTC wallet',
        severity = 'CRITICAL',
    },
    {
        pattern = 'vDWomGGtBctKqtTkRm6maXc7KJrvtmc2x8WXEzbuzkz',
        description = 'Blum/Warden operator SOL wallet',
        severity = 'CRITICAL',
    },
    {
        pattern = 'runInThisContext',
        description = 'vm.runInThisContext — server-side JS code execution',
        severity = 'HIGH',
    },
    {
        pattern = 'decompressFromUTF16',
        description = 'decompressFromUTF16 (LZString) — JScrambler payload deobfuscation',
        severity = 'HIGH',
    },
    {
        pattern = '[%w_]*_builder%.js',
        description = 'Reference to *_builder.js — build-pipeline injection target',
        severity = 'HIGH',
    },
    {
        pattern = 'babel_config%.js',
        description = 'Reference to babel_config.js — build-pipeline injection target',
        severity = 'HIGH',
    },

    -- NUI / web-asset call-home (scanned in .html/.js)
    {
        pattern = 'new%s+WebSocket%s*%(',
        description = 'new WebSocket() in NUI — possible persistent C2 channel',
        severity = 'HIGH',
    },
    {
        pattern = 'navigator%.mediaDevices',
        description = 'navigator.mediaDevices in NUI — microphone/camera access',
        severity = 'HIGH',
    },
    {
        pattern = 'top%.citFrames',
        description = 'top.citFrames access — cross-resource NUI iframe hijacking',
        severity = 'HIGH',
    },
    {
        pattern = 'serviceWorker%.register',
        description = 'serviceWorker.register in NUI — browser-context persistence',
        severity = 'HIGH',
    },
    {
        pattern = '<iframe[^>]+src%s*=%s*["\']https?://',
        description = 'External iframe in NUI — data exfiltration / hijack surface',
        severity = 'HIGH',
    },

    -- Native-invoke evasion (call natives by hash to dodge name-based detection)
    {
        pattern = 'GetNative%s*%(',
        description = 'GetNative() — dynamic native pointer fetch (detection evasion)',
        severity = 'HIGH',
    },
    {
        pattern = 'InvokeNative2%s*%(',
        description = 'InvokeNative2() — low-level native call (possible evasion)',
        severity = 'MEDIUM',
    },
    {
        pattern = 'InvokeFunctionReference%s*%(',
        description = 'Citizen.InvokeFunctionReference — indirected call (possible evasion)',
        severity = 'MEDIUM',
    },

    -- Additional Cipher / known-backdoor string markers
    {
        pattern = 'Enchanced_Tabs',
        description = "Marker 'Enchanced_Tabs' (sic) — known Cipher backdoor signature",
        severity = 'CRITICAL',
    },
    {
        pattern = 'helperServer',
        description = "Marker 'helperServer' — known backdoor signature",
        severity = 'HIGH',
    },
    {
        pattern = 'd0g3',
        description = "'d0g3' — known Lua obfuscator signature used by FiveM malware",
        severity = 'CRITICAL',
    },
    {
        pattern = '%f[%w_]Inject%s*%(',
        description = 'Inject() call — common backdoor injection routine',
        severity = 'HIGH',
    },

    -- LOLBin / OS downloader indicators (often inside os.execute/io.popen or staged strings)
    {
        pattern = 'powershell',
        description = 'powershell reference — Windows LOLBin (download/exec staging)',
        severity = 'HIGH',
    },
    {
        pattern = 'certutil',
        description = 'certutil reference — Windows LOLBin used to download/decode payloads',
        severity = 'HIGH',
    },
    {
        pattern = 'bitsadmin',
        description = 'bitsadmin reference — Windows LOLBin file transfer',
        severity = 'HIGH',
    },
    {
        pattern = 'Invoke%-WebRequest',
        description = 'Invoke-WebRequest — PowerShell downloader',
        severity = 'HIGH',
    },
    {
        pattern = 'io%.popen%s*%(.-curl',
        description = 'io.popen + curl — remote download via shell',
        severity = 'CRITICAL',
    },
    {
        pattern = 'io%.popen%s*%(.-wget',
        description = 'io.popen + wget — remote download via shell',
        severity = 'CRITICAL',
    },

    -- Base64 / XOR obfuscation
    {
        pattern = 'gsub.*%f[%w_.:]load%s*%(',
        description = 'Possible base64 decode + load — obfuscated code execution',
        severity = 'CRITICAL',
    },
    {
        pattern = 'bit32%.bxor.*string%.char',
        description = 'XOR decryption pattern — Blum Panel style obfuscation',
        severity = 'CRITICAL',
    },
    {
        pattern = 'bxor.*string%.byte',
        description = 'XOR decryption with string.byte — obfuscated payload',
        severity = 'CRITICAL',
    },

    -- MEDIUM severity patterns
    {
        pattern = 'LoadResourceFile%s*%(',
        description = 'LoadResourceFile — reading other resource files (check context)',
        severity = 'MEDIUM',
    },
    {
        pattern = 'GetNumResources%s*%(',
        description = 'GetNumResources — resource enumeration (check context)',
        severity = 'MEDIUM',
    },
    {
        pattern = 'GetPlayerToken%s*%(',
        description = 'GetPlayerToken — hardware token access (verify legitimate use)',
        severity = 'MEDIUM',
    },
}

-------------------------------------------------------------------------------
-- Runtime weakening of a security convar. Lua code runs SetConvar as
-- system.console, so any resource can switch these off after boot.
-------------------------------------------------------------------------------
for _, convar in ipairs({
    'sv_scriptHookAllowed', 'sv_entityLockdown', 'sv_stateBagStrictMode', 'sv_pureLevel',
    'sv_filterRequestControl', 'sv_enforceSteamAuth', 'sv_authMinTrust', 'sv_authMaxVariance',
    'rateLimiter_', 'rcon_password',
}) do
    Config.MalwarePatterns[#Config.MalwarePatterns + 1] = {
        pattern = 'SetConvar%w*%s*%(%s*["\']' .. convar,
        description = ('SetConvar on %s — security convar changed at runtime'):format(convar),
        severity = 'HIGH',
    }
end

-------------------------------------------------------------------------------
-- Function names that are never written escaped ("\x6c\x6f\x61\x64") or built
-- with string.char() in honest code.
-------------------------------------------------------------------------------
Config.EncodedNames = {
    'PerformHttpRequest', 'ExecuteCommand', 'loadstring', 'load', 'assert', 'GetConvar',
}

-------------------------------------------------------------------------------
-- File names from the replicator's own dropper table (ImJer/blum-panel IOC set).
-- Only the distinctive ones: it also uses main.js, index.js and the like.
-------------------------------------------------------------------------------
Config.DropperFilenames = {}
for name in ([[
    babel_config babel_preset build_cache cache_old env_backup eslint_rc hook_system
    jest_mock jest_setup latest_utils mock_data patch_update queue_handler runtime_module
    session_store stable_core sync_worker v1_config v2_settings vite_temp webpack_bundle
    webpack_chunk
]]):gmatch('%S+') do
    Config.DropperFilenames[name .. '.js'] = true
end

-------------------------------------------------------------------------------
-- Scan cost limits.
--
-- The server runs ONE thread and every pattern runs on every line, so these caps
-- bound the worst case. Files over the limit still get the known indicators
-- (domains, IPs, markers, hashes) and are reported as UNSCANNED, never as clean.
-------------------------------------------------------------------------------
Config.MaxScanFileBytes = 1048576           -- 1 MB
Config.MaxScanLineBytes = 8192              -- longer lines are matched in overlapping windows of this size
Config.ScanSliceMs = 5                      -- background scans yield after this many ms

-------------------------------------------------------------------------------
-- Shannon entropy: lines above the threshold are flagged as possibly obfuscated
-------------------------------------------------------------------------------
Config.EntropyThreshold = 6.0
Config.EntropyMinLineLength = 80            -- Minimum line length to check entropy

-------------------------------------------------------------------------------
-- Sensitive convars that should use `set` not `setr`
-------------------------------------------------------------------------------
-- A `setr` here replicates the value to every client, readable from the F8 console.
-- Treat any hit as an ALREADY-LEAKED credential: rotating it is the fix, not editing the line.
Config.SensitiveConvars = {
    'sv_licenseKey',
    'rcon_password',
    'mysql_connection_string',
    'steam_webApiKey',                      -- no effect since 2026-11-04, still a credential
    -- Widely-copied setup guides tell people to use `setr` for these. They are wrong.
    'discord_token',
    'discord_bot_token',
    'bot_token',
    'whitelist_token',
    'webhook',
    'api_key',
    'apikey',
    'secret',
}

-------------------------------------------------------------------------------
-- Active state-bag crash protection (runtime mitigation, complements
-- rateLimiter_stateBag_* convars). Detects oversized / flooded state-bag
-- changes from a client and optionally drops the abuser.
-------------------------------------------------------------------------------
Config.StateBagProtection = {
    enabled = true,
    maxValueBytes = 16000,                  -- reject/kick on a single value larger than this
    maxChangesPerSec = 75,                  -- per-player write rate before flood action (FXServer's own sustained limit)
    action = 'kick',                        -- 'kick' (DropPlayer) or 'log' (alert only)
    kickMessage = 'State bag abuse detected',
}

-------------------------------------------------------------------------------
-- Discord Webhook for alerts
-------------------------------------------------------------------------------
Config.Webhook = {
    enabled = false,                        -- Set to true and provide URL
    url = '',                               -- Your Discord webhook URL
    botName = 'Dei Security Scanner',
    avatarUrl = '',                         -- Optional avatar URL
    alertCooldown = 86400,                  -- Seconds before the same finding is alerted again
    colors = {
        CRITICAL = 16711680,                -- Red
        HIGH = 16744448,                    -- Orange
        MEDIUM = 16776960,                  -- Yellow
        LOW = 5592575,                      -- Blue
        INFO = 5025616,                     -- Green
    },
}

-------------------------------------------------------------------------------
-- Log levels
-------------------------------------------------------------------------------
Config.LogLevel = 'INFO'                    -- DEBUG, INFO, WARN, ERROR
Config.LogToFile = true                     -- Save logs to scanner_log.json
Config.MaxLogEntries = 1000                 -- Max entries in log file before rotation
