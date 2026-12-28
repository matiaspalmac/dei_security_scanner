Integrity = {}

local RESOURCE_NAME = GetCurrentResourceName()
local fileHashes = {}     -- [resource][file] = hash
local criticalHashes = nil -- [file] = hash, for Config.CriticalWatch; nil until the baseline is taken

-------------------------------------------------------------------------------
-- Change fingerprint.
--
-- There is no crypto library available here, and djb2 is a 32-bit non-crypto
-- hash: an adversary who knows the algorithm (it is open source) can pad a
-- modified file to preserve the digest. Pairing the hash with the exact byte
-- length forces any collision to ALSO match the original size, which removes
-- the trivial padding attack.
--
-- This is tamper *evidence*, not tamper proof. Treat it as detection, not as a
-- cryptographic guarantee.
-------------------------------------------------------------------------------
local function djb2Hash(str)
    if not str then return 0 end
    local hash = 5381
    for i = 1, #str do
        hash = ((hash << 5) + hash + str:byte(i)) & 0xFFFFFFFF
    end
    return hash
end

-- Fingerprint = "<length>:<djb2>"
local function fingerprint(content)
    if not content then return '0:0' end
    return ('%d:%d'):format(#content, djb2Hash(content))
end

-------------------------------------------------------------------------------
-- Build snapshot for a single resource
-------------------------------------------------------------------------------
function Integrity.SnapshotResource(resName, yield)
    if Config.WhitelistedResources[resName] then return end

    local state = GetResourceState(resName)
    if state ~= 'started' and state ~= 'starting' then return end

    local hashes, count = {}, 0
    for _, entry in ipairs(Scanner.ListFiles(resName)) do
        local content = LoadResourceFile(resName, entry.path)
        if content then
            hashes[entry.path] = fingerprint(content)
            count = count + 1
        end
        if yield then Scanner.Breathe() end
    end

    fileHashes[resName] = hashes
    Alerts.Debug(('Snapshot taken for %s: %d files'):format(resName, count))
end

-------------------------------------------------------------------------------
-- Build snapshot for ALL resources
-------------------------------------------------------------------------------
function Integrity.SnapshotAll()
    Alerts.Info('Building file integrity baseline...')
    local count = 0

    local numResources = GetNumResources()
    for i = 0, numResources - 1 do
        local resName = GetResourceByFindIndex(i)
        if resName then
            Integrity.SnapshotResource(resName, true)
            count = count + 1
        end
    end

    Integrity.SnapshotCritical()

    Alerts.Info(('Integrity baseline built: %d resources indexed'):format(count))
end

-------------------------------------------------------------------------------
-- txAdmin watch (Config.CriticalWatch), outside the normal whitelist
-------------------------------------------------------------------------------
local function readCriticalFiles()
    local watch = Config.CriticalWatch
    local contents = {}
    for _, path in ipairs(Scanner.Walk(watch.resource, watch.dir)) do
        contents[path] = LoadResourceFile(watch.resource, path)
        Scanner.Breathe()
    end
    return contents
end

local function criticalFinding(path, description, content)
    return {
        severity = 'CRITICAL',
        resource = Config.CriticalWatch.resource,
        file = path,
        description = description,
        content = content,
    }
end

local function markerFindings(path, content, findings)
    for _, marker in ipairs(Config.CriticalWatchMarkers) do
        if content:find(marker, 1, true) then
            findings[#findings + 1] = criticalFinding(path,
                ('txAdmin is infected: marker "%s" (Blum/Warden). Reinstall the artifact; do not clean the file by hand'):format(marker))
        end
    end
end

-- A baseline of an already infected file would hide the infection, so the
-- markers are checked before the current state is accepted.
function Integrity.SnapshotCritical()
    local findings, hashes = {}, {}
    for path, content in pairs(readCriticalFiles()) do
        hashes[path] = fingerprint(content)
        markerFindings(path, content, findings)
    end
    criticalHashes = hashes
    for _, f in ipairs(findings) do
        Alerts.Threat(f.severity, f.resource, f.file, f.description, f.content)
    end
    return findings
end

function Integrity.VerifyCritical()
    if not criticalHashes then return {} end
    local findings = {}

    for path, content in pairs(readCriticalFiles()) do
        local current, baseline = fingerprint(content), criticalHashes[path]
        if current ~= baseline then
            findings[#findings + 1] = criticalFinding(path,
                ('txAdmin file %s at runtime — likely supply-chain injection (Blum/Warden)'):format(baseline and 'modified' or 'added'),
                ('Fingerprint (len:hash): %s -> %s'):format(baseline or 'none', current))
            markerFindings(path, content, findings)

            -- Highest-signal event there is: bypass the allowlist.
            for _, f in ipairs(Scanner.ScanFileContent(content, Config.CriticalWatch.resource, path, { noSuppress = true, yield = true })) do
                f.description = '[CRITICAL WATCH] ' .. f.description
                findings[#findings + 1] = f
            end
            criticalHashes[path] = current
        end
    end

    return findings
end

-------------------------------------------------------------------------------
-- Verify integrity of a single resource
-------------------------------------------------------------------------------
function Integrity.VerifyResource(resName)
    local hashes = fileHashes[resName]
    if not hashes or Config.WhitelistedResources[resName] then return {} end
    if GetResourceState(resName) ~= 'started' then return {} end

    local findings, seen = {}, {}
    for _, entry in ipairs(Scanner.ListFiles(resName)) do
        local file = entry.path
        local content = LoadResourceFile(resName, file)
        if content then
            seen[file] = true
            local current, baseline = fingerprint(content), hashes[file]
            if current ~= baseline then
                findings[#findings + 1] = {
                    severity = 'HIGH',
                    resource = resName,
                    file = file,
                    description = baseline and 'File modified since last snapshot — possible runtime injection'
                        or 'New file detected since last snapshot — possible code injection',
                    content = ('Fingerprint (len:hash): %s -> %s'):format(baseline or 'none', current),
                }
                for _, f in ipairs(Scanner.ScanFileContent(content, resName, file, { yield = true })) do
                    f.description = (baseline and '[MODIFIED FILE] ' or '[NEW FILE] ') .. f.description
                    findings[#findings + 1] = f
                end
                hashes[file] = current -- report each change once
            end
        end
        Scanner.Breathe()
    end

    for file in pairs(hashes) do
        if not seen[file] then
            findings[#findings + 1] = {
                severity = 'MEDIUM',
                resource = resName,
                file = file,
                description = 'File deleted since last snapshot',
            }
            hashes[file] = nil
        end
    end

    return findings
end

-------------------------------------------------------------------------------
-- Full integrity check across all resources
-------------------------------------------------------------------------------
function Integrity.VerifyAll()
    Alerts.Debug('Running integrity verification...')
    local allFindings = {}

    local numResources = GetNumResources()
    for i = 0, numResources - 1 do
        local resName = GetResourceByFindIndex(i)
        if resName then
            local findings = Integrity.VerifyResource(resName)
            for _, finding in ipairs(findings) do
                allFindings[#allFindings + 1] = finding
                Alerts.Threat(finding.severity, finding.resource, finding.file, finding.description, finding.content)
            end
        end
    end

    -- Critical watch files (txAdmin monitor, etc.) — outside the normal whitelist
    local criticalFindings = Integrity.VerifyCritical()
    for _, finding in ipairs(criticalFindings) do
        allFindings[#allFindings + 1] = finding
        Alerts.Threat(finding.severity, finding.resource, finding.file, finding.description, finding.content)
    end

    if #allFindings > 0 then
        Alerts.Warn(('Integrity check found %d issues'):format(#allFindings))
    else
        Alerts.Debug('Integrity check passed — no changes detected')
    end

    return allFindings
end

-------------------------------------------------------------------------------
-- Cleanup data for a stopped resource (prevent memory leak)
-------------------------------------------------------------------------------
function Integrity.CleanupResource(resName)
    fileHashes[resName] = nil
end

-------------------------------------------------------------------------------
-- Get current snapshot stats
-------------------------------------------------------------------------------
function Integrity.GetStats()
    local resourceCount = 0
    local fileCount = 0

    for resName, files in pairs(fileHashes) do
        resourceCount = resourceCount + 1
        for _ in pairs(files) do
            fileCount = fileCount + 1
        end
    end

    return {
        resources = resourceCount,
        files = fileCount,
    }
end
