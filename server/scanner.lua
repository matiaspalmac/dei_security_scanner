Scanner = {}

local RESOURCE_NAME = GetCurrentResourceName()

-- Running total of findings suppressed by the allowlist (audit / summary use).
local suppressedTotal = 0

-------------------------------------------------------------------------------
-- Trust / context-awareness (false-positive suppression)
-------------------------------------------------------------------------------

---@param resName string
---@return boolean
function Scanner.IsTrusted(resName)
    if not resName then return false end
    if Config.TrustedResources and Config.TrustedResources[resName] then
        return true
    end
    local prefixes = Config.TrustedResourcePrefixes
    if prefixes then
        for _, prefix in ipairs(prefixes) do
            if resName:sub(1, #prefix) == prefix then
                return true
            end
        end
    end
    return false
end

-- Collect the explicit allowlist rules that apply to a resource (resource-specific + '*').
local function allowRulesFor(resName)
    local list = Config.AllowList
    if not list then return nil end
    local specific, global = list[resName], list['*']
    if not specific and not global then return nil end
    return specific, global
end

local function descMatchesAny(desc, rules)
    if not rules then return false end
    for _, pat in ipairs(rules) do
        if desc:find(pat) then return true end
    end
    return false
end

-- Decide what to do with a single finding: 'allow' | 'suppress' | 'downgrade'.
---@param resName string
---@param finding table
---@return 'allow'|'suppress'|'downgrade'
function Scanner.Classify(resName, finding)
    local desc = finding.description or ''

    -- 1) Explicit per-resource (or global) allowlist always suppresses.
    local specific, global = allowRulesFor(resName)
    if descMatchesAny(desc, specific) or descMatchesAny(desc, global) then
        return 'suppress'
    end

    -- 2) Trusted resource + context-sensitive heuristic → suppress/downgrade.
    --    Hard IOCs are not in Config.ContextSensitivePatterns, so they fall
    --    through to 'allow' and always fire — trust never blinds them.
    if Scanner.IsTrusted(resName) and Config.ContextSensitivePatterns then
        for _, pat in ipairs(Config.ContextSensitivePatterns) do
            if desc:find(pat) then
                return Config.AllowlistMode == 'downgrade' and 'downgrade' or 'suppress'
            end
        end
    end

    return 'allow'
end

local DOWNGRADE_MAP = { CRITICAL = 'LOW', HIGH = 'LOW', MEDIUM = 'LOW' }

-- Apply the allowlist to a finding list. Returns the filtered list.
---@param resName string
---@param findings table[]
---@return table[]
function Scanner.FilterFindings(resName, findings)
    if #findings == 0 then return findings end

    local out = {}
    for _, f in ipairs(findings) do
        local verdict = Scanner.Classify(resName, f)
        if verdict == 'suppress' then
            suppressedTotal = suppressedTotal + 1
            if Alerts and Alerts.Debug then
                Alerts.Debug(('Suppressed (allowlist) %s in %s/%s: %s'):format(
                    f.severity, resName, f.file or '?', f.description))
            end
        elseif verdict == 'downgrade' then
            f.severity = DOWNGRADE_MAP[f.severity] or f.severity
            f.suppressed = true
            f.description = f.description .. ' [allowlisted: trusted resource]'
            out[#out + 1] = f
        else
            out[#out + 1] = f
        end
    end
    return out
end

function Scanner.GetSuppressedCount() return suppressedTotal end
function Scanner.ResetSuppressedCount() suppressedTotal = 0 end

-------------------------------------------------------------------------------
-- Shannon entropy calculation
-------------------------------------------------------------------------------
local log2 = math.log(2)

local function shannonEntropy(str)
    if not str or #str == 0 then return 0 end

    local freq = {}
    local len = #str
    for i = 1, len do
        local c = str:byte(i)
        freq[c] = (freq[c] or 0) + 1
    end

    local entropy = 0
    for _, count in pairs(freq) do
        local p = count / len
        if p > 0 then
            entropy = entropy - p * (math.log(p) / log2)
        end
    end

    return entropy
end

-------------------------------------------------------------------------------
-- Check for hex-encoded strings
-------------------------------------------------------------------------------
local function checkHexEncoding(line, lineNum, resource, file, findings)
    -- Long hex sequences: \x50\x65\x72\x66...
    local hexSeq = line:match('(\\x%x%x\\x%x%x\\x%x%x\\x%x%x\\x%x%x+)')
    if hexSeq then
        -- Check against known signatures
        local matched = false
        for sig, name in pairs(Config.HexSignatures) do
            if line:find(sig, 1, true) then
                findings[#findings + 1] = {
                    severity = 'CRITICAL',
                    resource = resource,
                    file = file,
                    line = lineNum,
                    description = ('Hex-encoded "%s" detected — obfuscation evasion'):format(name),
                    content = line:sub(1, 200),
                }
                matched = true
                break
            end
        end

        if not matched then
            findings[#findings + 1] = {
                severity = 'HIGH',
                resource = resource,
                file = file,
                line = lineNum,
                description = 'Long hex-encoded string detected — potential obfuscation',
                content = line:sub(1, 200),
            }
        end
    end
end

-------------------------------------------------------------------------------
-- Check for string.char() building function names
-------------------------------------------------------------------------------
local function checkStringChar(line, lineNum, resource, file, findings)
    -- string.char(80,101,114,...) with more than 5 arguments
    local charCall = line:match('string%.char%s*%(([^)]+)%)')
    if charCall then
        local count = 1
        for _ in charCall:gmatch(',') do
            count = count + 1
        end
        if count > 5 then
            -- Try to decode what it builds
            local decoded = {}
            for num in charCall:gmatch('(%d+)') do
                local n = tonumber(num)
                if n and n >= 32 and n <= 126 then
                    decoded[#decoded + 1] = string.char(n)
                end
            end
            local decodedStr = table.concat(decoded)

            findings[#findings + 1] = {
                severity = 'CRITICAL',
                resource = resource,
                file = file,
                line = lineNum,
                description = ('string.char() building function name (%d chars) — obfuscation'):format(count),
                content = ('Decoded: "%s"'):format(decodedStr:sub(1, 100)),
            }
        end
    end
end

-------------------------------------------------------------------------------
-- Check for hex array decoding pattern
-------------------------------------------------------------------------------
local function checkHexArrayDecode(line, lineNum, resource, file, findings)
    -- tonumber(var, 16) combined with string.char — hex array decode pattern
    if line:match('string%.char%s*%(%s*tonumber%s*%(.-,%s*16%s*%)') then
        findings[#findings + 1] = {
            severity = 'CRITICAL',
            resource = resource,
            file = file,
            line = lineNum,
            description = 'Hex array decoding pattern — string.char(tonumber(x, 16))',
            content = line:sub(1, 200),
        }
    end
end

-------------------------------------------------------------------------------
-- Check for domain matches in URLs
-------------------------------------------------------------------------------
local function checkDomains(line, lineNum, resource, file, findings)
    -- Check malicious domains
    local lineLower = line:lower()
    for _, domain in ipairs(Config.MaliciousDomains) do
        if lineLower:find(domain, 1, true) then
            findings[#findings + 1] = {
                severity = 'CRITICAL',
                resource = resource,
                file = file,
                line = lineNum,
                description = ('Known malicious domain detected: %s'):format(domain),
                content = line:sub(1, 200),
            }
            return -- One domain match per line is enough
        end
    end

    -- Check known C2 IP addresses
    if Config.MaliciousIPs then
        for _, ip in ipairs(Config.MaliciousIPs) do
            if line:find(ip, 1, true) then
                findings[#findings + 1] = {
                    severity = 'CRITICAL',
                    resource = resource,
                    file = file,
                    line = lineNum,
                    description = ('Known C2 IP address detected: %s'):format(ip),
                    content = line:sub(1, 200),
                }
                return
            end
        end
    end

    -- Check suspicious URL patterns
    for _, pattern in ipairs(Config.SuspiciousURLPatterns) do
        if line:match(pattern) then
            findings[#findings + 1] = {
                severity = 'HIGH',
                resource = resource,
                file = file,
                line = lineNum,
                description = ('Suspicious URL pattern: %s'):format(pattern),
                content = line:sub(1, 200),
            }
            return
        end
    end
end

-------------------------------------------------------------------------------
-- Check for Discord webhook exfiltration patterns
-------------------------------------------------------------------------------
local function checkWebhookExfiltration(content, resource, file, findings)
    local hasWebhook = content:find('discord%.com/api/webhooks/') or content:find('discordapp%.com/api/webhooks/')
    if not hasWebhook then return end

    local hasGetConvar = content:find('GetConvar') and (
        content:find('sv_licenseKey') or
        content:find('rcon_password') or
        content:find('mysql_connection_string') or
        content:find('steam_webApiKey')
    )

    local hasIdentifierLoop = content:find('GetPlayerIdentifier') and (
        content:find('GetNumPlayerIndices') or
        content:find('GetPlayers') or
        content:find('for.-pairs')
    )

    if hasGetConvar then
        findings[#findings + 1] = {
            severity = 'CRITICAL',
            resource = resource,
            file = file,
            line = nil,
            description = 'Discord webhook + sensitive convar access — credential exfiltration pattern',
            content = nil,
        }
    end

    if hasIdentifierLoop then
        findings[#findings + 1] = {
            severity = 'HIGH',
            resource = resource,
            file = file,
            line = nil,
            description = 'Discord webhook + bulk player identifier collection — data exfiltration pattern',
            content = nil,
        }
    end
end

-------------------------------------------------------------------------------
-- Full-file RCE proximity check — fetch + dynamic exec anywhere in the same file.
-- Catches backdoors that split PerformHttpRequest and load() across lines (a
-- common evasion against single-line pattern matching).
-------------------------------------------------------------------------------
local function checkRceProximity(content, resource, file, findings)
    if not content:find('PerformHttpRequest') then return end
    -- %f[%w_] is a frontier guard: it anchors `load`/`loadstring` to a real word
    -- boundary so we DON'T match download(), upload(), reload(), preload(), etc.
    -- (a very common legitimate-code false positive for split-line RCE detection).
    local hasExec = content:find('%f[%w_]load%s*%(')
        or content:find('%f[%w_]loadstring%s*%(')
        or content:find('assert%s*%(%s*%f[%w_]load')
    if hasExec then
        findings[#findings + 1] = {
            severity = 'CRITICAL',
            resource = resource,
            file = file,
            line = nil,
            description = 'PerformHttpRequest and dynamic execution (load/loadstring) in the same file — remote code execution backdoor pattern',
            content = nil,
        }
    end
end

-------------------------------------------------------------------------------
-- Known-bad file hash check (djb2 of full content vs Config.KnownBadHashes)
-------------------------------------------------------------------------------
local function djb2Hash(str)
    if not str then return 0 end
    local hash = 5381
    for i = 1, #str do
        hash = ((hash << 5) + hash + str:byte(i)) & 0xFFFFFFFF
    end
    return hash
end

local function checkKnownHash(content, resource, file, findings)
    if not Config.KnownBadHashes then return end
    local label = Config.KnownBadHashes[djb2Hash(content)]
    if label then
        findings[#findings + 1] = {
            severity = 'CRITICAL',
            resource = resource,
            file = file,
            line = nil,
            description = ('Known malicious file (hash match): %s'):format(label),
            content = nil,
        }
    end
end

-------------------------------------------------------------------------------
-- Scan a single file's content
-------------------------------------------------------------------------------
---@param content string
---@param resource string
---@param file string
---@param opts? { noSuppress?: boolean }  -- noSuppress bypasses the allowlist (use when a watched file is KNOWN to have changed)
function Scanner.ScanFileContent(content, resource, file, opts)
    local findings = {}

    if not content or content == '' then return findings end

    opts = opts or {}

    -- Cost guard. One server thread: an oversized file would hold it for the
    -- duration of ~166 patterns per line plus entropy. Report, do not silently
    -- pass — an unscanned file is not a clean file.
    local maxBytes = Config.MaxScanFileBytes or 1048576
    if #content > maxBytes then
        findings[#findings + 1] = {
            severity = 'LOW',
            resource = resource,
            file = file,
            line = 0,
            description = ('UNSCANNED — file is %d bytes (limit %d). Review it manually; it was NOT cleared.')
                :format(#content, maxBytes),
        }
        return findings
    end

    -- Full-file checks
    checkKnownHash(content, resource, file, findings)
    checkRceProximity(content, resource, file, findings)
    checkWebhookExfiltration(content, resource, file, findings)

    -- Yielding is only safe on background scans. The onResourceStarting path
    -- must stay synchronous or CancelEvent() no longer blocks the start.
    local yieldEvery = opts.yield and (Config.ScanYieldEveryLines or 2000) or nil
    local maxLine = Config.MaxScanLineBytes or 8192

    -- Per-line scanning
    local lineNum = 0
    for rawLine in content:gmatch('[^\r\n]+') do
        lineNum = lineNum + 1

        if yieldEvery and lineNum % yieldEvery == 0 then Wait(0) end

        -- A minified bundle is often a single enormous line. Bound the work per
        -- line; the head carries the loader/IOC in practice.
        local line = #rawLine > maxLine and rawLine:sub(1, maxLine) or rawLine

        -- Skip comments
        local trimmed = line:match('^%s*(.-)%s*$') or ''
        if trimmed:sub(1, 2) == '--' then
            goto continue
        end

        -- Pattern matching
        for _, pat in ipairs(Config.MalwarePatterns) do
            if line:match(pat.pattern) then
                findings[#findings + 1] = {
                    severity = pat.severity,
                    resource = resource,
                    file = file,
                    line = lineNum,
                    description = pat.description,
                    content = line:sub(1, 200),
                }
            end
        end

        -- Hex encoding detection
        checkHexEncoding(line, lineNum, resource, file, findings)

        -- string.char() building
        checkStringChar(line, lineNum, resource, file, findings)

        -- Hex array decode
        checkHexArrayDecode(line, lineNum, resource, file, findings)

        -- Domain checking
        checkDomains(line, lineNum, resource, file, findings)

        -- Shannon entropy (only for long lines)
        if #trimmed >= Config.EntropyMinLineLength then
            local entropy = shannonEntropy(trimmed)
            if entropy > Config.EntropyThreshold then
                findings[#findings + 1] = {
                    severity = 'HIGH',
                    resource = resource,
                    file = file,
                    line = lineNum,
                    description = ('High Shannon entropy: %.2f bits/char (threshold: %.1f) — potential obfuscation'):format(entropy, Config.EntropyThreshold),
                    content = trimmed:sub(1, 100) .. '...',
                }
            end
        end

        ::continue::
    end

    -- Apply the allowlist / context-awareness layer unless explicitly bypassed.
    if opts and opts.noSuppress then
        return findings
    end
    return Scanner.FilterFindings(resource, findings)
end

-------------------------------------------------------------------------------
-- Get list of script files from a resource's metadata
-------------------------------------------------------------------------------
local function getResourceScripts(resName)
    local scripts = {}
    local scriptTypes = { 'server_script', 'client_script', 'shared_script' }

    for _, scriptType in ipairs(scriptTypes) do
        local count = GetNumResourceMetadata(resName, scriptType)
        if count and count > 0 then
            for i = 0, count - 1 do
                local scriptFile = GetResourceMetadata(resName, scriptType, i)
                if scriptFile and scriptFile ~= '' then
                    -- Handle glob patterns like 'server/*.lua'
                    if scriptFile:find('%*') then
                        -- For glob patterns we need to try common expansions
                        -- FiveM resolves these internally, we can't enumerate directly
                        -- Mark it as a glob for special handling
                        scripts[#scripts + 1] = { file = scriptFile, glob = true, type = scriptType }
                    else
                        scripts[#scripts + 1] = { file = scriptFile, glob = false, type = scriptType }
                    end
                end
            end
        end
    end

    return scripts
end

-------------------------------------------------------------------------------
-- Try to expand glob patterns by reading known file patterns
-------------------------------------------------------------------------------
local function tryReadFile(resName, filePath)
    local content = LoadResourceFile(resName, filePath)
    return content
end

-------------------------------------------------------------------------------
-- Scan a single resource
-------------------------------------------------------------------------------
---@param resName string
---@param opts table|nil  { yield = true } — only for background scans. The
---       onResourceStarting path must NOT yield: CancelEvent() has to run in the
---       same tick as the handler or the resource starts anyway.
function Scanner.ScanResource(resName, opts)
    if Config.WhitelistedResources[resName] then
        return {}
    end

    local state = GetResourceState(resName)
    if state ~= 'started' and state ~= 'starting' then
        return {}
    end

    local allFindings = {}
    local filesScanned = 0

    -- Get declared scripts from metadata
    local scripts = getResourceScripts(resName)

    -- Also try to read manifest and config files directly
    local extraFiles = { 'fxmanifest.lua', '__resource.lua', 'config.lua', 'shared.lua' }
    for _, f in ipairs(extraFiles) do
        local content = tryReadFile(resName, f)
        if content then
            local findings = Scanner.ScanFileContent(content, resName, f, opts)
            for _, finding in ipairs(findings) do
                allFindings[#allFindings + 1] = finding
            end
            filesScanned = filesScanned + 1
        end
    end

    -- Scan NUI / declared 'file' assets (html, js) and ui_page
    do
        local nuiFiles = {}
        local fileCount = GetNumResourceMetadata(resName, 'file')
        if fileCount and fileCount > 0 then
            for i = 0, fileCount - 1 do
                local f = GetResourceMetadata(resName, 'file', i)
                if f and f ~= '' and not f:find('%*') then nuiFiles[#nuiFiles + 1] = f end
            end
        end
        local uiPage = GetResourceMetadata(resName, 'ui_page', 0)
        if uiPage and uiPage ~= '' then nuiFiles[#nuiFiles + 1] = uiPage end

        for _, f in ipairs(nuiFiles) do
            local ext = f:match('%.(%w+)$')
            if ext and Config.ScannableExtensions[ext] then
                local content = tryReadFile(resName, f)
                if content then
                    local findings = Scanner.ScanFileContent(content, resName, f, opts)
                    for _, finding in ipairs(findings) do
                        allFindings[#allFindings + 1] = finding
                    end
                    filesScanned = filesScanned + 1
                end
            end
        end
    end

    -- Scan declared script files
    for _, script in ipairs(scripts) do
        if not script.glob then
            local ext = script.file:match('%.(%w+)$')
            if ext and Config.ScannableExtensions[ext] then
                local content = tryReadFile(resName, script.file)
                if content then
                    local findings = Scanner.ScanFileContent(content, resName, script.file, opts)
                    for _, finding in ipairs(findings) do
                        allFindings[#allFindings + 1] = finding
                    end
                    filesScanned = filesScanned + 1
                end
            end
        else
            -- For glob patterns, try common subdirectory files
            local base = script.file:match('^(.+)/') or ''
            local commonFiles = {
                base .. '/main.lua', base .. '/server.lua', base .. '/client.lua',
                base .. '/init.lua', base .. '/config.lua', base .. '/utils.lua',
            }
            for _, f in ipairs(commonFiles) do
                local content = tryReadFile(resName, f)
                if content then
                    local findings = Scanner.ScanFileContent(content, resName, f, opts)
                    for _, finding in ipairs(findings) do
                        allFindings[#allFindings + 1] = finding
                    end
                    filesScanned = filesScanned + 1
                end
            end
        end
    end

    if filesScanned > 0 then
        Alerts.Debug(('Scanned %s: %d files, %d findings'):format(resName, filesScanned, #allFindings))
    elseif #scripts > 0 then
        -- Declared scripts but nothing readable → escrow-protected (.fxap) or path-mismatch.
        -- Escrowed source cannot be scanned; the resource is only as safe as its vendor.
        Alerts.Info(('%s: declared scripts unreadable (likely escrow-protected) — not scanned'):format(resName))
    end

    return allFindings
end

-------------------------------------------------------------------------------
-- Full scan of all resources
-------------------------------------------------------------------------------
function Scanner.FullScan()
    Alerts.Info('Starting full resource scan...')
    local startTime = os.clock()
    local suppressedBefore = suppressedTotal

    local allFindings = {}
    local resourceCount = 0

    local numResources = GetNumResources()
    for i = 0, numResources - 1 do
        local resName = GetResourceByFindIndex(i)
        if resName then
            -- Background scan: safe to yield inside large files.
            local findings = Scanner.ScanResource(resName, { yield = true })
            if #findings > 0 then
                for _, finding in ipairs(findings) do
                    allFindings[#allFindings + 1] = finding
                    Alerts.Threat(finding.severity, finding.resource, finding.file, finding.description, finding.content)
                end
            end
            resourceCount = resourceCount + 1
        end

        -- Yield periodically to prevent server freezing
        if i % 20 == 0 then
            Wait(0)
        end
    end

    local elapsed = os.clock() - startTime
    Alerts.Info(('Full scan complete: %d resources scanned in %.2fs'):format(resourceCount, elapsed))

    local suppressed = suppressedTotal - suppressedBefore
    if suppressed > 0 then
        Alerts.Info(('%d finding(s) suppressed by allowlist (trusted/known-good resources) — run with Config.Debug for detail'):format(suppressed))
    end

    -- Sort findings: CRITICAL first
    local severityOrder = { CRITICAL = 1, HIGH = 2, MEDIUM = 3, LOW = 4 }
    table.sort(allFindings, function(a, b)
        return (severityOrder[a.severity] or 5) < (severityOrder[b.severity] or 5)
    end)

    Alerts.ScanSummary(allFindings)

    return allFindings
end
