Config = {}
Config.Locale = 'es'

-------------------------------------------------------------------------------
-- General
-------------------------------------------------------------------------------
Config.Debug = false                        -- Print verbose debug logs
Config.ScanOnStart = true                   -- Full scan when scanner resource starts
Config.ScanOnResourceStart = true           -- Scan each resource as it starts
Config.BlockMaliciousResources = true       -- CancelEvent() on onResourceStarting if malware found
Config.PeriodicScanInterval = 300           -- Seconds between periodic full scans (0 = disabled)
Config.IntegrityCheckInterval = 60          -- Seconds between integrity checks (0 = disabled)

-------------------------------------------------------------------------------
-- Resources to skip (never scan these)
-------------------------------------------------------------------------------
Config.WhitelistedResources = {
    ['dei_security_scanner'] = true,
    ['monitor'] = true,                     -- txAdmin monitor
    ['yarn'] = true,
    ['webpack'] = true,
    ['[system]'] = true,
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
}

-------------------------------------------------------------------------------
-- Known malicious domains
-------------------------------------------------------------------------------
Config.MaliciousDomains = {
    'cipher-panel.me',
    'ciphercheats.com',
    'blum-panel.me',
    'fivehub-panel.site',
    'fivehub.xyz',
    'keyx.club',
    'dark-utilities.xyz',
    'ketamin.cc',
    'admin-panel.sbs',
    'malware-panel.io',
    'docsfivem.com',
    'thedreamoffivem.com',
    'rpserveur.fr',
    'pqzskjptss.shop',
    'abxcgraovp.pics',
    'sayebrouhk.com',
}

-------------------------------------------------------------------------------
-- Suspicious URL patterns (Lua patterns)
-------------------------------------------------------------------------------
Config.SuspiciousURLPatterns = {
    '/_i/i%?to=',                           -- Cipher Panel URL pattern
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
        pattern = 'PerformHttpRequest.*load%s*%(',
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
        description = 'SaveResourceFile writing .lua file — potential code injection',
        severity = 'CRITICAL',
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
        pattern = "GetConvar%s*%(%s*['\"]steam_webApiKey['\"]",
        description = 'GetConvar("steam_webApiKey") — Steam API key access',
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

    -- Base64 / XOR obfuscation
    {
        pattern = 'gsub.*[A-Za-z0-9+/].*load',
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
-- Hex-encoded function names to detect
-- Maps hex sequences to the function they represent
-------------------------------------------------------------------------------
Config.HexSignatures = {
    ['\\x50\\x65\\x72\\x66\\x6f\\x72\\x6d\\x48\\x74\\x74\\x70\\x52\\x65\\x71\\x75\\x65\\x73\\x74'] = 'PerformHttpRequest',
    ['\\x6c\\x6f\\x61\\x64\\x73\\x74\\x72\\x69\\x6e\\x67'] = 'loadstring',
    ['\\x61\\x73\\x73\\x65\\x72\\x74'] = 'assert',
    ['\\x6c\\x6f\\x61\\x64'] = 'load',
    ['\\x45\\x78\\x65\\x63\\x75\\x74\\x65\\x43\\x6f\\x6d\\x6d\\x61\\x6e\\x64'] = 'ExecuteCommand',
}

-------------------------------------------------------------------------------
-- Shannon entropy threshold
-- Lines with entropy above this are flagged as potentially obfuscated
-------------------------------------------------------------------------------
Config.EntropyThreshold = 6.0
Config.EntropyMinLineLength = 80            -- Minimum line length to check entropy

-------------------------------------------------------------------------------
-- Sensitive convars that should use `set` not `setr`
-------------------------------------------------------------------------------
Config.SensitiveConvars = {
    'sv_licenseKey',
    'rcon_password',
    'mysql_connection_string',
    'steam_webApiKey',
}

-------------------------------------------------------------------------------
-- Discord Webhook for alerts
-------------------------------------------------------------------------------
Config.Webhook = {
    enabled = false,                        -- Set to true and provide URL
    url = '',                               -- Your Discord webhook URL
    botName = 'Dei Security Scanner',
    avatarUrl = '',                         -- Optional avatar URL
    alertCooldown = 30,                     -- Seconds between repeated alerts for same finding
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
