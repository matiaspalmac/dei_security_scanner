local RESOURCE_NAME = GetCurrentResourceName()
local VERSION = GetResourceMetadata(RESOURCE_NAME, 'version', 0) or 'unknown'

-------------------------------------------------------------------------------
-- Startup banner
-------------------------------------------------------------------------------
local function printBanner()
    print('^3╔══════════════════════════════════════════╗^0')
    print(('^3║   ^0Dei Security Scanner v%-6s^3            ║^0'):format(VERSION))
    print('^3║   ^0Runtime malware detection for FiveM^3   ║^0')
    print('^3╚══════════════════════════════════════════╝^0')
end

-------------------------------------------------------------------------------
-- Admin commands
-------------------------------------------------------------------------------

-- Full scan
RegisterCommand('dei_scan', function(source, args)
    if source ~= 0 then
        Alerts.Warn(('Player %d tried to run dei_scan — server console only'):format(source))
        return
    end

    local target = args[1]
    if target then
        -- Scan specific resource
        Alerts.Info(('Manual scan of resource: %s'):format(target))
        local findings = Scanner.ScanResource(target)
        for _, finding in ipairs(findings) do
            Alerts.Threat(finding.severity, finding.resource, finding.file, finding.description, finding.content)
        end
        if #findings == 0 then
            Alerts.Info(('No threats found in %s'):format(target))
        else
            Alerts.ScanSummary(findings)
        end
    else
        -- Full scan
        Scanner.FullScan()
    end
end, true) -- restricted to admins

-- Integrity check
RegisterCommand('dei_integrity', function(source)
    if source ~= 0 then return end
    Integrity.VerifyAll()
end, true)

-- ConVar check
RegisterCommand('dei_convars', function(source)
    if source ~= 0 then return end
    Monitor.CheckConvars()
    Monitor.ScanConvarAccess()
end, true)

-- Status
RegisterCommand('dei_status', function(source)
    if source ~= 0 then return end

    local stats = Integrity.GetStats()
    print('^3[DEI-SECURITY]^0 ^2=== Scanner Status ===^0')
    print('^3[DEI-SECURITY]^0   Integrity baseline: ' .. stats.resources .. ' resources, ' .. stats.files .. ' files')
    print('^3[DEI-SECURITY]^0   Periodic scan: ' .. (Config.PeriodicScanInterval > 0 and (Config.PeriodicScanInterval .. 's') or 'disabled'))
    print('^3[DEI-SECURITY]^0   Integrity check: ' .. (Config.IntegrityCheckInterval > 0 and (Config.IntegrityCheckInterval .. 's') or 'disabled'))
    print('^3[DEI-SECURITY]^0   Block malicious: ' .. (Config.BlockMaliciousResources and 'YES' or 'NO'))
    print('^3[DEI-SECURITY]^0   Webhook: ' .. (Config.Webhook.enabled and 'enabled' or 'disabled'))
    print('^3[DEI-SECURITY]^0   Scan on start: ' .. (Config.ScanOnResourceStart and 'YES' or 'NO'))

    -- Allowlist / false-positive suppression summary
    local trustedCount = 0
    for _ in pairs(Config.TrustedResources or {}) do trustedCount = trustedCount + 1 end
    local prefixes = table.concat(Config.TrustedResourcePrefixes or {}, ', ')
    print('^3[DEI-SECURITY]^0   Trusted resources: ' .. trustedCount
        .. (prefixes ~= '' and (' (+ prefixes: ' .. prefixes .. ')') or ''))
    print('^3[DEI-SECURITY]^0   Allowlist mode: ' .. (Config.AllowlistMode or 'suppress'))
    print('^3[DEI-SECURITY]^0   Findings suppressed (session): ' .. Scanner.GetSuppressedCount())
end, true)

-- Force re-snapshot
RegisterCommand('dei_snapshot', function(source)
    if source ~= 0 then return end
    Integrity.SnapshotAll()
end, true)

-- Flush logs
RegisterCommand('dei_flush', function(source)
    if source ~= 0 then return end
    Alerts.FlushLogs()
    Alerts.Info('Logs flushed to scanner_log.json')
end, true)

-- Allowlist inspection — shows what the scanner treats as trusted/known-good
RegisterCommand('dei_allowlist', function(source)
    if source ~= 0 then return end
    print('^3[DEI-SECURITY]^0 ^2=== Allowlist / Trust Config ===^0')
    print('^3[DEI-SECURITY]^0   Mode: ' .. (Config.AllowlistMode or 'suppress')
        .. ' | Findings suppressed this session: ' .. Scanner.GetSuppressedCount())

    print('^3[DEI-SECURITY]^0   Trusted prefixes: ' .. (table.concat(Config.TrustedResourcePrefixes or {}, ', ')))

    local names = {}
    for name in pairs(Config.TrustedResources or {}) do names[#names + 1] = name end
    table.sort(names)
    print(('^3[DEI-SECURITY]^0   Trusted resources (%d):'):format(#names))
    for _, name in ipairs(names) do
        print('^3[DEI-SECURITY]^0     - ' .. name)
    end

    if Config.AllowList and next(Config.AllowList) then
        print('^3[DEI-SECURITY]^0   Explicit per-resource rules:')
        for res, rules in pairs(Config.AllowList) do
            print(('^3[DEI-SECURITY]^0     %s: %s'):format(res, table.concat(rules, ', ')))
        end
    end
    print('^3[DEI-SECURITY]^0   Note: hard IOCs (malware domains, known backdoor markers,')
    print('^3[DEI-SECURITY]^0   RCE proximity, txData/admins.json, …) ALWAYS fire — trust never blinds them.')
end, true)

-- Help
RegisterCommand('dei_help', function(source)
    if source ~= 0 then return end
    print('^3[DEI-SECURITY]^0 ^2=== Available Commands ===^0')
    print('^3[DEI-SECURITY]^0   dei_scan [resource]  — Full scan or scan specific resource')
    print('^3[DEI-SECURITY]^0   dei_integrity        — Run integrity verification')
    print('^3[DEI-SECURITY]^0   dei_convars          — Check sensitive convar exposure')
    print('^3[DEI-SECURITY]^0   dei_status           — Show scanner status')
    print('^3[DEI-SECURITY]^0   dei_allowlist        — Show trusted resources & suppression config')
    print('^3[DEI-SECURITY]^0   dei_snapshot         — Rebuild integrity baseline')
    print('^3[DEI-SECURITY]^0   dei_flush            — Flush log buffer to file')
    print('^3[DEI-SECURITY]^0   dei_help             — Show this help')
end, true)

-------------------------------------------------------------------------------
-- Periodic scan loop
-------------------------------------------------------------------------------
local function startPeriodicScan()
    if Config.PeriodicScanInterval <= 0 then return end

    CreateThread(function()
        -- Wait for initial scan to complete
        Wait(Config.PeriodicScanInterval * 1000)

        while true do
            Alerts.Debug('Periodic scan starting...')
            Scanner.FullScan()
            Wait(Config.PeriodicScanInterval * 1000)
        end
    end)

    Alerts.Info(('Periodic scan scheduled every %ds'):format(Config.PeriodicScanInterval))
end

-------------------------------------------------------------------------------
-- Periodic integrity check loop
-------------------------------------------------------------------------------
local function startIntegrityLoop()
    if Config.IntegrityCheckInterval <= 0 then return end

    CreateThread(function()
        -- Wait for baseline to be built
        Wait(Config.IntegrityCheckInterval * 1000)

        while true do
            Integrity.VerifyAll()
            Wait(Config.IntegrityCheckInterval * 1000)
        end
    end)

    Alerts.Info(('Integrity check scheduled every %ds'):format(Config.IntegrityCheckInterval))
end

-------------------------------------------------------------------------------
-- Initialization
-------------------------------------------------------------------------------
CreateThread(function()
    -- Wait a moment for all resources to load
    Wait(3000)

    ValidateConfig({
        { field = 'Locale', required = false, type = 'string' },
    }, 'dei_security_scanner')

    printBanner()
    Alerts.Info('Initializing...')

    -- Build integrity baseline
    Integrity.SnapshotAll()

    -- Check convars
    Monitor.CheckConvars()
    Monitor.ScanConvarAccess()

    -- Initial full scan
    if Config.ScanOnStart then
        Scanner.FullScan()
    end

    -- Start periodic tasks
    startPeriodicScan()
    startIntegrityLoop()

    Alerts.Info('Scanner active — monitoring resources')
end)

-- Cleanup on stop
AddEventHandler('onResourceStop', function(resName)
    if resName ~= RESOURCE_NAME then return end
    Alerts.FlushLogs()
    Alerts.Info('Scanner shutting down')
end)
