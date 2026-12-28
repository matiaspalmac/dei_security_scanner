Monitor = {}

local RESOURCE_NAME = GetCurrentResourceName()

-- Convar names are interpolated into Lua patterns below. Escape every magic
-- character so a future entry with '-' or '.' cannot silently change meaning
-- (a pattern that matches nothing is a detection that never fires).
local function escapePattern(s)
    return (s:gsub('[%^%$%(%)%%%.%[%]%*%+%-%?]', '%%%1'))
end

-------------------------------------------------------------------------------
-- ConVar protection check
-- Verifies sensitive convars use `set` not `setr`
-------------------------------------------------------------------------------
function Monitor.CheckConvars()
    Alerts.Info('Checking sensitive convar configuration...')
    local issues = {}

    -- Scan all resources for setr usage with sensitive convars
    local numResources = GetNumResources()
    for i = 0, numResources - 1 do
        local resName = GetResourceByFindIndex(i)
        if resName and not Config.WhitelistedResources[resName] then
            local manifest = LoadResourceFile(resName, 'fxmanifest.lua')
                or LoadResourceFile(resName, '__resource.lua')

            if manifest then
                for _, convar in ipairs(Config.SensitiveConvars) do
                    -- Escape the convar: it is interpolated into a Lua pattern, and a
                    -- future entry containing '-' or '.' would silently change meaning.
                    if manifest:find('setr%s+' .. escapePattern(convar)) then
                        issues[#issues + 1] = {
                            severity = 'CRITICAL',
                            resource = resName,
                            file = 'fxmanifest.lua',
                            description = ('Sensitive convar "%s" uses setr — exposed to clients via F8 console!'):format(convar),
                        }
                        Alerts.Threat('CRITICAL', resName, 'fxmanifest.lua',
                            ('setr %s — clients can read this in F8 console! Use "set" instead'):format(convar))
                    end
                end
            end

            -- Also check config files
            local configFiles = { 'config.lua', 'server.cfg', 'config.cfg' }
            for _, cfgFile in ipairs(configFiles) do
                local content = LoadResourceFile(resName, cfgFile)
                if content then
                    for _, convar in ipairs(Config.SensitiveConvars) do
                        if content:find('setr%s+' .. escapePattern(convar)) then
                            issues[#issues + 1] = {
                                severity = 'CRITICAL',
                                resource = resName,
                                file = cfgFile,
                                description = ('Sensitive convar "%s" uses setr in %s'):format(convar, cfgFile),
                            }
                            Alerts.Threat('CRITICAL', resName, cfgFile,
                                ('setr %s found — clients can read this! Change to "set"'):format(convar))
                        end
                    end
                end
            end
        end

        Scanner.Breathe()
    end

    if #issues == 0 then
        -- Deliberately NOT "passed". LoadResourceFile is resource-relative, so the
        -- real server.cfg — where a `setr mysql_connection_string` actually lives —
        -- is unreadable from a resource. Reporting a pass here would be a false
        -- assurance about the one file that matters most.
        Alerts.Info('ConVar check: no `setr` of a sensitive convar found in any RESOURCE file.')
        Alerts.Info('  NOTE: the server\'s own server.cfg cannot be read from a resource and was NOT checked.')
        Alerts.Info('  Verify it by hand: every secret must use `set`, never `setr` (setr replicates to clients).')
    end

    return issues
end

-------------------------------------------------------------------------------
-- Resource lifecycle hooks
-------------------------------------------------------------------------------

-- Scan resource BEFORE it starts — can cancel if malware found
AddEventHandler('onResourceStarting', function(resName)
    if resName == RESOURCE_NAME then return end
    if Config.WhitelistedResources[resName] then return end
    if not Config.ScanOnResourceStart then return end

    Alerts.Debug(('Resource starting: %s — scanning...'):format(resName))

    local findings = Scanner.ScanResource(resName)

    local hasCritical = false
    for _, finding in ipairs(findings) do
        Alerts.Threat(finding.severity, finding.resource, finding.file, finding.description, finding.content)
        if finding.severity == 'CRITICAL' then
            hasCritical = true
        end
    end

    if hasCritical and Config.BlockMaliciousResources then
        Alerts.Error(('BLOCKED resource "%s" from starting — CRITICAL malware detected (%d findings)'):format(
            resName, #findings
        ))
        CancelEvent()
    end
end)

-- After resource starts — take integrity snapshot
AddEventHandler('onResourceStart', function(resName)
    if resName == RESOURCE_NAME then return end
    if Config.WhitelistedResources[resName] then return end

    -- Take integrity snapshot for the new resource
    Integrity.SnapshotResource(resName)
end)

-- Resource stopped — clean up integrity data to prevent memory leak
AddEventHandler('onResourceStop', function(resName)
    if resName == RESOURCE_NAME then return end
    Integrity.CleanupResource(resName)
    Alerts.Debug(('Resource stopped: %s (integrity data cleaned)'):format(resName))
end)

-- Detect resource list refresh (someone ran `refresh` command)
AddEventHandler('onResourceListRefresh', function()
    Alerts.Info('Resource list refreshed — will scan new resources as they start')
end)

-------------------------------------------------------------------------------
-- Player connection monitoring
-------------------------------------------------------------------------------
AddEventHandler('playerConnecting', function(name, setKickReason, deferrals)
    local src = source
    local identifiers = GetPlayerIdentifiers(src)

    -- Log connection with identifiers for audit trail
    local idList = {}
    for _, id in ipairs(identifiers) do
        if not id:find('^ip:') then -- Don't log IPs
            idList[#idList + 1] = id
        end
    end

    Alerts.Debug(('Player connecting: %s [%s]'):format(name, table.concat(idList, ', ')))
end)
