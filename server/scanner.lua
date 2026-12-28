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
-- Encoded function names
-------------------------------------------------------------------------------
local function toChar(n)
    return n and n < 256 and string.char(n) or ''
end

-- Resolve "\x6c", "\108" and "\u{6c}" escapes the way Lua and JS would.
local function decodeEscapes(line)
    return (line
        :gsub('\\x(%x%x)', function(h) return toChar(tonumber(h, 16)) end)
        :gsub('\\u{(%x+)}', function(h) return toChar(tonumber(h, 16)) end)
        :gsub('\\u00(%x%x)', function(h) return toChar(tonumber(h, 16)) end)
        :gsub('\\(%d%d?%d?)', function(d) return toChar(tonumber(d)) end))
end

-- Name of the first sensitive function present in `text` as a whole word.
local function findSensitiveName(text)
    for _, name in ipairs(Config.EncodedNames) do
        if text:find('%f[%w_]' .. name .. '%f[^%w_]') then return name end
    end
end

local function checkEncodedNames(line, report)
    if line:find('\\', 1, true) then
        local decoded = decodeEscapes(line)
        local name = decoded ~= line and findSensitiveName(decoded)
        if name and not line:find(name, 1, true) then
            report('CRITICAL', ('Escape-encoded "%s" detected — obfuscation evasion'):format(name), line)
        elseif line:find('\\x%x%x\\x%x%x\\x%x%x\\x%x%x\\x%x%x') then
            report('HIGH', 'Long hex-encoded string detected — potential obfuscation', line)
        end
    end

    -- string.char(80,101,114,...) with four or more numeric arguments
    for args in line:gmatch('string%.char%s*%(([%d%s,]+)%)') do
        local decoded, count = {}, 0
        for num in args:gmatch('%d+') do
            count = count + 1
            decoded[count] = toChar(tonumber(num))
        end
        local text = table.concat(decoded)
        if count >= 4 and (findSensitiveName(text) or text:find('://', 1, true)) then
            report('CRITICAL', 'string.char() building a function name or URL — obfuscation', 'Decoded: ' .. text)
        elseif count > 5 then
            report('HIGH', 'string.char() building a string from numbers — possible obfuscation', 'Decoded: ' .. text)
        end
    end

    if line:find('string%.char%s*%(%s*tonumber%s*%(.-,%s*16%s*%)') then
        report('CRITICAL', 'Hex array decoding pattern — string.char(tonumber(x, 16))', line)
    end
end

-------------------------------------------------------------------------------
-- Known infrastructure. Matched on the whole file, comments included: these
-- are literal strings with no legitimate use, and it keeps them effective on
-- files too large for the per-line pass.
-------------------------------------------------------------------------------
local function checkInfrastructure(content, report)
    local lower = content:lower()
    for _, domain in ipairs(Config.MaliciousDomains) do
        local pos = lower:find(domain, 1, true)
        if pos then
            report('CRITICAL', ('Known malicious domain detected: %s'):format(domain), nil, pos)
        end
    end
    for _, ip in ipairs(Config.MaliciousIPs) do
        local pos = content:find(ip, 1, true)
        if pos then
            report('CRITICAL', ('Known C2 IP address detected: %s'):format(ip), nil, pos)
        end
    end
end

-------------------------------------------------------------------------------
-- Code pushed out of the editor's view behind a long run of whitespace
-------------------------------------------------------------------------------
local HIDDEN_RUNS = { (' '):rep(200), ('\t'):rep(60) }

local function checkHiddenCode(content, report)
    for _, run in ipairs(HIDDEN_RUNS) do
        local init = 1
        while true do
            local from = content:find(run, init, true)
            if not from then break end
            local _, blankEnd = content:find('^[ \t]+', from)
            if content:find('^[^\r\n]', blankEnd + 1) then
                report('HIGH', 'Code hidden behind a long run of whitespace', content:sub(blankEnd + 1, blankEnd + 200), from)
                break
            end
            init = blankEnd + 1
        end
    end
end

-- Blum injects its script entry on the same line as a commented-out decoy, or
-- points the manifest at a dotfile / dot-directory .js that listings hide.
local MANIFEST_DECOY = '%-%-%[%[[^%]]*%]%]' .. ('%s'):rep(20) .. '%s*["\'][^"\'\n]*%.js["\']'

local function checkManifest(content, report)
    local decoy = content:find(MANIFEST_DECOY)
    if decoy then
        report('CRITICAL', 'fxmanifest hidden injection — script entry padded behind a commented-out decoy', nil, decoy)
    end
    for pos, path in content:gmatch('()["\']([^"\'\n]*%.[cm]?js)["\']') do
        if ('/' .. path):find('/%.[^./]') then
            report('CRITICAL', 'fxmanifest loads a hidden dotfile script', path, pos)
        end
    end
end

-------------------------------------------------------------------------------
-- Check for Discord webhook exfiltration patterns
-------------------------------------------------------------------------------
local function checkWebhookExfiltration(content, report)
    if not (content:find('discord.com/api/webhooks/', 1, true)
        or content:find('discordapp.com/api/webhooks/', 1, true)) then
        return
    end

    if content:find('GetConvar', 1, true) and (
        content:find('sv_licenseKey', 1, true)
        or content:find('rcon_password', 1, true)
        or content:find('mysql_connection_string', 1, true)
    ) then
        report('CRITICAL', 'Discord webhook + sensitive convar access — credential exfiltration pattern')
    end

    if content:find('GetPlayerIdentifier', 1, true) and (
        content:find('GetNumPlayerIndices', 1, true)
        or content:find('GetPlayers', 1, true)
    ) then
        report('HIGH', 'Discord webhook + bulk player identifier collection — data exfiltration pattern')
    end
end

-------------------------------------------------------------------------------
-- Full-file RCE proximity check — fetch + dynamic exec anywhere in the same file.
-- Catches backdoors that split PerformHttpRequest and load() across lines (a
-- common evasion against single-line pattern matching).
-------------------------------------------------------------------------------
local function checkRceProximity(content, isLua, report)
    if isLua then
        if not content:find('PerformHttpRequest', 1, true) then return end
        -- %f[%w_] anchors to a word boundary so download(), reload() or a
        -- method such as store.load() / store:load() do not count.
        if content:find('%f[%w_.:]load%s*%(') or content:find('%f[%w_.:]loadstring%s*%(')
            or content:find('%f[%w_]_[GE]N?V?%.load') then
            report('CRITICAL', 'PerformHttpRequest and dynamic execution (load/loadstring) in the same file — remote code execution backdoor pattern')
        end
        return
    end

    -- The XOR key is random per dropper, so match the structure, not the key.
    if content:find('fromCharCode%s*%(%s*[%w_$]+%s*%[%s*[%w_$]+%s*%]%s*%^%s*[%w_$]+%s*%)') then
        local executes = content:find('%f[%w_$.]eval%s*%(')
            or content:find('new%s+Function%s*%(')
            or content:find('runInThisContext', 1, true)
        report(executes and 'CRITICAL' or 'HIGH', executes
            and 'String.fromCharCode(a[i]^k) + eval — JS XOR dropper (Blum/Warden)'
            or 'String.fromCharCode(a[i]^k) — JS XOR decoder')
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

local function checkKnownHash(content, report)
    if not next(Config.KnownBadHashes) then return end
    local label = Config.KnownBadHashes[djb2Hash(content)]
    if label then
        report('CRITICAL', ('Known malicious file (hash match): %s'):format(label))
    end
end

-- Longest run of plain characters every match of `pattern` must contain, and
-- whether that run is the entire pattern. One plain find over the file with it
-- rules out most patterns before the per-line pass.
local function anchorOf(pattern)
    local best, run, i, literal = '', '', 1, true
    local function flush()
        if #run > #best then best = run end
        run = ''
    end
    while i <= #pattern do
        local c, char = pattern:sub(i, i), nil
        if c == '%' and pattern:sub(i + 1, i + 1) == 'f' then
            i = pattern:find(']', i + 4, true) + 1
        elseif c == '%' then
            char = pattern:match('^%p', i + 1)
            i = i + 2
        elseif c == '[' then
            i = pattern:find(']', pattern:sub(i + 1, i + 1) == '^' and i + 3 or i + 2, true) + 1
        else
            char = not c:find('[%^%$%(%)%.]') and c or nil
            i = i + 1
        end

        local quantifier = pattern:match('^[%*%?%-%+]', i)
        if quantifier then i = i + 1 end
        if char and not quantifier then
            run = run .. char
        else
            literal = false
            flush()
        end
    end
    flush()
    return best, literal
end

for _, pat in ipairs(Config.MalwarePatterns) do
    pat.anchor, pat.literal = anchorOf(pat.pattern)
end

-- A line is only skipped when the whole of it is a line comment. Block comments
-- can close mid-line (`--]] load(x)`) and `--` means nothing in JS or HTML.
local function isLineComment(line)
    return line:find('^%s*%-%-') and not line:find('^%s*%-%-%[=*%[') and not line:find('%]=*%]')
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

    -- One finding per description and file; the first location is reported.
    local reported = {}
    local function report(severity, description, excerpt, pos, line)
        if reported[description] then return end
        reported[description] = true
        if pos then
            line = select(2, content:sub(1, pos):gsub('\n', '\n')) + 1
            excerpt = excerpt or content:sub(math.max(1, pos - 40), pos + 160)
        end
        findings[#findings + 1] = {
            severity = severity,
            resource = resource,
            file = file,
            line = line,
            description = description,
            content = excerpt and excerpt:sub(1, 200) or nil,
        }
    end

    local function finish()
        if opts.noSuppress then return findings end
        return Scanner.FilterFindings(resource, findings)
    end

    if content:sub(1, 4) == '\27Lua' then
        report('HIGH', 'Precompiled Lua bytecode — cannot be reviewed, NOT cleared')
        return finish()
    end

    local ext = (file:match('%.(%w+)$') or ''):lower()
    local isLua = ext == 'lua'

    -- Whole-file checks, applied whatever the file size.
    checkKnownHash(content, report)
    checkInfrastructure(content, report)
    checkHiddenCode(content, report)
    checkRceProximity(content, isLua, report)
    checkWebhookExfiltration(content, report)
    if file == 'fxmanifest.lua' or file == '__resource.lua' then checkManifest(content, report) end

    local maxBytes = Config.MaxScanFileBytes
    local oversized = #content > maxBytes
    local active = {}
    for _, pat in ipairs(Config.MalwarePatterns) do
        local pos = content:find(pat.anchor, 1, true)
        if pos and not (oversized or opts.literalOnly) then
            active[#active + 1] = pat
        elseif pos and pat.literal and pat.severity == 'CRITICAL' then
            report(pat.severity, pat.description, nil, pos)
        end
    end

    if opts.literalOnly then return finish() end
    if oversized then
        report('LOW', ('UNSCANNED — file is %d bytes (limit %d), only known indicators were checked. Review it manually; it was NOT cleared.')
            :format(#content, maxBytes))
        return finish()
    end

    -- Long lines are matched in overlapping windows, so padding cannot push code
    -- out of reach and a minified bundle cannot make one match unbounded.
    local window = Config.MaxScanLineBytes
    local step = window - 512
    local normalized = content:find('\r', 1, true) and content:gsub('\r\n?', '\n') or content

    local hasEncoding = content:find('\\', 1, true) or content:find('string.char', 1, true)
    local lineNum = 0
    for rawLine in normalized:gmatch('([^\n]*)\n?') do
        lineNum = lineNum + 1

        if not (isLua and isLineComment(rawLine)) then
            for from = 1, #rawLine, step do
                local line = #rawLine > window and rawLine:sub(from, from + window - 1) or rawLine
                if opts.yield then Scanner.Breathe() end

                for _, pat in ipairs(active) do
                    if not reported[pat.description] and line:find(pat.pattern) then
                        report(pat.severity, pat.description, line, nil, lineNum)
                    end
                end

                local function reportLine(severity, description, excerpt)
                    report(severity, description, excerpt, nil, lineNum)
                end

                if hasEncoding then checkEncodedNames(line, reportLine) end

                for _, pattern in ipairs(Config.SuspiciousURLPatterns) do
                    if line:find(pattern) then
                        reportLine('HIGH', ('Suspicious URL pattern: %s'):format(pattern), line)
                    end
                end

                if #line >= Config.EntropyMinLineLength and not reported.entropy
                    and shannonEntropy(line) > Config.EntropyThreshold then
                    reported.entropy = true
                    reportLine('HIGH', ('High Shannon entropy (threshold: %.1f bits/char) — potential obfuscation')
                        :format(Config.EntropyThreshold), line)
                end

                if from + window > #rawLine then break end
            end
        end
    end

    return finish()
end

-------------------------------------------------------------------------------
-- Cooperative yielding for background work: give the server thread back after
-- a few milliseconds. Never call it from onResourceStarting, where CancelEvent()
-- must run in the same tick.
-------------------------------------------------------------------------------
local sliceStart = GetGameTimer()

function Scanner.Breathe()
    if GetGameTimer() - sliceStart >= Config.ScanSliceMs then
        Wait(0)
        sliceStart = GetGameTimer()
    end
end

-------------------------------------------------------------------------------
-- Resource file enumeration
-------------------------------------------------------------------------------
local MAX_FILES = 5000
-- Dependencies and game assets. A manifest entry pointing inside one of these is
-- still followed, so nothing that actually runs is skipped.
local SKIP_DIRS = { ['node_modules'] = true, ['stream'] = true, ['.git'] = true }
local ASSET_EXT = {}
for ext in ('png jpg jpeg gif webp svg ico bmp ogg mp3 wav webm mp4 ttf otf woff woff2 css scss map md txt sql ytd ydr yft ymap ytyp ybn ycd ymt meta xml dat rel awc gfx'):gmatch('%w+') do
    ASSET_EXT[ext] = true
end
local CODE_EXT = { lua = true, js = true, mjs = true, cjs = true }

local function extensionOf(path)
    return (path:match('%.(%w+)$') or ''):lower()
end

-- io.readdir is part of the FXServer Lua sandbox since December 2024.
function Scanner.CanEnumerate() return type(io.readdir) == 'function' end

-- Append every scannable file below `dir` ('' = resource root) to `out`.
function Scanner.Walk(resName, dir, out)
    out = out or {}
    if not Scanner.CanEnumerate() then return out end

    local pending = { dir }
    while #pending > 0 and #out < MAX_FILES do
        local current = table.remove(pending)
        local handle = io.readdir(('@%s/%s'):format(resName, current))
        if handle then
            for name in handle:lines() do
                local path = current == '' and name or (current .. '/' .. name)
                local ext = extensionOf(name)
                if Config.ScannableExtensions[ext] then
                    out[#out + 1] = path
                elseif not ASSET_EXT[ext] and not SKIP_DIRS[name] then
                    -- readdir does not say what is a directory; a file lists as empty.
                    pending[#pending + 1] = path
                end
            end
            handle:close()
        end
    end
    return out
end

-- FXServer globs: `**/` spans directories, `*` and `?` stay inside one.
local function globToPattern(glob)
    local pattern = glob:lower()
        :gsub('[%^%$%(%)%%%.%[%]%+%-]', '%%%0')
        :gsub('%*%*/?', '\1')
        :gsub('%*', '[^/]*')
        :gsub('%?', '[^/]')
        :gsub('\1', '.-')
    return '^' .. pattern .. '$'
end

local SCRIPT_KEYS = { 'server_script', 'client_script', 'shared_script' }

---@return table[] files { path, declared, script }
---@return number unresolved wildcard script entries that could not be expanded
function Scanner.ListFiles(resName)
    local files, index, globs = {}, {}, {}

    local function add(path, declared, script)
        local entry = index[path:lower()]
        if not entry then
            entry = { path = path }
            index[path:lower()] = entry
            files[#files + 1] = entry
        end
        entry.declared = entry.declared or declared
        entry.script = entry.script or script
    end

    local function declare(value, script)
        if not value or value == '' or value:sub(1, 1) == '@' or value:find('^%w+://') then return end
        value = value:gsub('\\', '/'):gsub('/+', '/'):gsub('^%./', '')
        if value:find('[%*%?]') then
            globs[#globs + 1] = { value = value, pattern = globToPattern(value), script = script }
        else
            add(value, true, script)
        end
    end

    add('fxmanifest.lua', true)
    add('__resource.lua', true)

    local function readKey(key, script)
        for i = 0, (GetNumResourceMetadata(resName, key) or 0) - 1 do
            declare(GetResourceMetadata(resName, key, i), script)
        end
    end

    -- `server_scripts 'x.lua'` (string, not table) keeps the plural key. Legacy
    -- ignores that entry; GTA V Enhanced runs it.
    for _, key in ipairs(SCRIPT_KEYS) do
        readKey(key, true)
        readKey(key .. 's', true)
    end
    for _, key in ipairs({ 'file', 'files', 'ui_page', 'loadscreen' }) do readKey(key) end

    if not Scanner.CanEnumerate() then
        return files, #globs
    end

    local found = Scanner.Walk(resName, '')
    for _, glob in ipairs(globs) do
        local prefix = glob.value:match('^([^%*%?]*)/') or ''
        if prefix ~= '' then Scanner.Walk(resName, prefix, found) end
    end

    for _, path in ipairs(found) do
        local lower, matched = path:lower(), false
        for _, glob in ipairs(globs) do
            if lower:find(glob.pattern) then
                matched = true
                add(path, true, glob.script)
            end
        end
        if not matched and CODE_EXT[extensionOf(path)] then add(path, false) end
    end

    return files, 0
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

    -- No check for 'starting' here: GTA V Enhanced still reports 'loaded' while
    -- onResourceStarting runs, and returning early would let the resource start.
    if GetResourceState(resName) == 'missing' then return {} end

    opts = opts or {}
    local allFindings = {}
    local function note(severity, file, description)
        local findings = { { severity = severity, resource = resName, file = file, description = description } }
        for _, f in ipairs(Scanner.FilterFindings(resName, findings)) do
            allFindings[#allFindings + 1] = f
        end
    end

    local filesScanned, declaredScripts, escrowed = 0, 0, 0
    local files, unresolved = Scanner.ListFiles(resName)
    local literalOnly = { literalOnly = true, yield = opts.yield }

    for _, entry in ipairs(files) do
        local ext = extensionOf(entry.path)
        if entry.script then declaredScripts = declaredScripts + 1 end

        if Config.ScannableExtensions[ext] then
            local content = LoadResourceFile(resName, entry.path)
            if content and content:sub(1, 4) == 'FXAP' then
                escrowed = escrowed + 1
            elseif content then
                filesScanned = filesScanned + 1

                -- Files the manifest never loads only get the known indicators:
                -- UI sources and tooling would otherwise drown the report.
                local found = Scanner.ScanFileContent(content, resName, entry.path, entry.declared and opts or literalOnly)
                for _, finding in ipairs(found) do
                    allFindings[#allFindings + 1] = finding
                end

                local base = entry.path:match('[^/]+$'):lower()
                if Config.DropperFilenames[base] then
                    note('HIGH', entry.path, 'File name used by the Blum/Warden dropper')
                end
            end
        elseif entry.script and ext == 'dll' then
            note('LOW', entry.path, 'UNSCANNED — compiled .NET assembly. Review its source; it was NOT cleared.')
        end

        if opts.yield then Scanner.Breathe() end
    end

    if #files >= MAX_FILES then
        note('LOW', nil, ('UNSCANNED — more than %d files, the rest were NOT checked.'):format(MAX_FILES))
    end
    if unresolved > 0 then
        note('LOW', 'fxmanifest.lua', 'UNSCANNED — wildcard entries cannot be expanded on this artifact (needs io.readdir, December 2024 or newer).')
    end

    Alerts.Debug(('Scanned %s: %d files, %d findings'):format(resName, filesScanned, #allFindings))
    if escrowed > 0 then
        -- Escrowed source cannot be scanned; the resource is only as safe as its vendor.
        Alerts.Info(('%s: %d of %d script files are escrow-protected — not scanned'):format(resName, escrowed, declaredScripts))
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
        if resName and GetResourceState(resName) == 'started' then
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

        Scanner.Breathe()
    end

    local elapsed = os.clock() - startTime
    Alerts.Info(('Full scan complete: %d resources scanned in %.2fs'):format(resourceCount, elapsed))

    local suppressed = suppressedTotal - suppressedBefore
    if suppressed > 0 then
        Alerts.Info(('%d finding(s) suppressed by allowlist (trusted/known-good resources) — set Config.LogLevel to DEBUG for detail'):format(suppressed))
    end

    -- Sort findings: CRITICAL first
    local severityOrder = { CRITICAL = 1, HIGH = 2, MEDIUM = 3, LOW = 4 }
    table.sort(allFindings, function(a, b)
        return (severityOrder[a.severity] or 5) < (severityOrder[b.severity] or 5)
    end)

    Alerts.ScanSummary(allFindings)

    return allFindings
end
