Integrity = {}

local RESOURCE_NAME = GetCurrentResourceName()
local fileHashes = {}     -- [resource][file] = hash
local fileSnapshots = {}  -- [resource] = { files = {name=true}, timestamp = os.time() }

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
-- Get all declared files for a resource from metadata
-------------------------------------------------------------------------------
---@return string[] files, boolean hasWildcard
local function getResourceFiles(resName)
    local files = {}
    local metaKeys = { 'server_script', 'client_script', 'shared_script', 'file' }
    local hasWildcard = false

    for _, key in ipairs(metaKeys) do
        local count = GetNumResourceMetadata(resName, key)
        if count and count > 0 then
            for i = 0, count - 1 do
                local f = GetResourceMetadata(resName, key, i)
                if f and f ~= '' then
                    -- A glob cannot be enumerated from Lua: LoadResourceFile needs an
                    -- exact path and there is no directory-listing native. Those files
                    -- therefore get NO integrity baseline — which matters, because a
                    -- wildcard include is exactly how an injected script gets loaded.
                    if f:find('%*') then
                        hasWildcard = true
                    else
                        files[#files + 1] = f
                    end
                end
            end
        end
    end

    -- Always include manifest
    files[#files + 1] = 'fxmanifest.lua'
    files[#files + 1] = '__resource.lua'

    return files, hasWildcard
end

-------------------------------------------------------------------------------
-- Build snapshot for a single resource
-------------------------------------------------------------------------------
function Integrity.SnapshotResource(resName)
    if Config.WhitelistedResources[resName] then return end

    local state = GetResourceState(resName)
    if state ~= 'started' and state ~= 'starting' then return end

    fileHashes[resName] = fileHashes[resName] or {}

    local files, hasWildcard = getResourceFiles(resName)
    local snapshot = { files = {}, timestamp = os.time(), wildcard = hasWildcard }

    for _, file in ipairs(files) do
        local content = LoadResourceFile(resName, file)
        if content then
            local hash = fingerprint(content)
            fileHashes[resName][file] = hash
            snapshot.files[file] = true
        end
    end

    fileSnapshots[resName] = snapshot
    Alerts.Debug(('Snapshot taken for %s: %d files'):format(resName, #files))

    -- Surface the blind spot rather than leaving the resource looking covered.
    if hasWildcard and not Scanner.IsTrusted(resName) then
        Alerts.Warn(('%s uses a wildcard script include — those files have NO integrity baseline. '
            .. 'An injected script there will not be detected by integrity checks; prefer explicit file lists.')
            :format(resName))
    end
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
            Integrity.SnapshotResource(resName)
            count = count + 1
        end

        if i % 30 == 0 then
            Wait(0)
        end
    end

    Integrity.SnapshotCritical()

    Alerts.Info(('Integrity baseline built: %d resources indexed'):format(count))
end

-------------------------------------------------------------------------------
-- Snapshot critical watch files (bypasses the whitelist — see Config.CriticalWatchFiles)
-------------------------------------------------------------------------------
function Integrity.SnapshotCritical()
    if not Config.CriticalWatchFiles then return end
    for _, entry in ipairs(Config.CriticalWatchFiles) do
        local content = LoadResourceFile(entry.resource, entry.file)
        if content then
            fileHashes[entry.resource] = fileHashes[entry.resource] or {}
            fileHashes[entry.resource][entry.file] = fingerprint(content)
            Alerts.Debug(('Critical watch baseline: %s/%s'):format(entry.resource, entry.file))
        end
    end
end

-------------------------------------------------------------------------------
-- Verify critical watch files for tampering (change = likely supply-chain injection)
-------------------------------------------------------------------------------
function Integrity.VerifyCritical()
    if not Config.CriticalWatchFiles then return {} end
    local findings = {}

    for _, entry in ipairs(Config.CriticalWatchFiles) do
        local content = LoadResourceFile(entry.resource, entry.file)
        if content then
            local currentHash = fingerprint(content)
            local baseline = fileHashes[entry.resource] and fileHashes[entry.resource][entry.file]

            if baseline == nil then
                -- File appeared after baseline (txAdmin started late) — snapshot it now
                fileHashes[entry.resource] = fileHashes[entry.resource] or {}
                fileHashes[entry.resource][entry.file] = currentHash
            elseif currentHash ~= baseline then
                findings[#findings + 1] = {
                    severity = 'CRITICAL',
                    resource = entry.resource,
                    file = entry.file,
                    description = 'Critical txAdmin file modified at runtime — likely supply-chain injection (Blum/Warden)',
                    content = ('Fingerprint changed (len:hash): %s -> %s'):format(tostring(baseline), tostring(currentHash)),
                }

                -- Scan the modified content for the specific markers. A watched
                -- txAdmin file changing at runtime is the highest-signal supply-
                -- chain event there is, so bypass the allowlist for full detection.
                local scanFindings = Scanner.ScanFileContent(content, entry.resource, entry.file, { noSuppress = true })
                for _, f in ipairs(scanFindings) do
                    f.description = '[CRITICAL WATCH] ' .. f.description
                    findings[#findings + 1] = f
                end

                fileHashes[entry.resource][entry.file] = currentHash
            end
        end
    end

    return findings
end

-------------------------------------------------------------------------------
-- Verify integrity of a single resource
-------------------------------------------------------------------------------
function Integrity.VerifyResource(resName)
    if Config.WhitelistedResources[resName] then return {} end
    if not fileHashes[resName] then return {} end

    local findings = {}
    local state = GetResourceState(resName)
    if state ~= 'started' then return {} end

    -- Check known files for changes
    for file, originalHash in pairs(fileHashes[resName]) do
        local currentContent = LoadResourceFile(resName, file)
        if currentContent then
            local currentHash = fingerprint(currentContent)
            if currentHash ~= originalHash then
                findings[#findings + 1] = {
                    severity = 'HIGH',
                    resource = resName,
                    file = file,
                    description = 'File modified since last snapshot — possible runtime injection',
                    content = ('Fingerprint changed (len:hash): %s -> %s'):format(tostring(originalHash), tostring(currentHash)),
                }

                -- Re-scan the modified file for malware
                local scanFindings = Scanner.ScanFileContent(currentContent, resName, file)
                for _, f in ipairs(scanFindings) do
                    f.description = '[MODIFIED FILE] ' .. f.description
                    findings[#findings + 1] = f
                end

                -- Update hash to new value (avoid repeated alerts)
                fileHashes[resName][file] = currentHash
            end
        else
            -- File was deleted
            findings[#findings + 1] = {
                severity = 'MEDIUM',
                resource = resName,
                file = file,
                description = 'File deleted since last snapshot',
                content = nil,
            }
            fileHashes[resName][file] = nil
        end
    end

    -- Check for NEW files that weren't in the original snapshot
    local currentFiles = getResourceFiles(resName)
    local snapshot = fileSnapshots[resName]

    if snapshot then
        for _, file in ipairs(currentFiles) do
            if not snapshot.files[file] then
                local content = LoadResourceFile(resName, file)
                if content then
                    findings[#findings + 1] = {
                        severity = 'HIGH',
                        resource = resName,
                        file = file,
                        description = 'New file detected since last snapshot — possible code injection',
                        content = ('Size: %d bytes'):format(#content),
                    }

                    -- Scan the new file
                    local scanFindings = Scanner.ScanFileContent(content, resName, file)
                    for _, f in ipairs(scanFindings) do
                        f.description = '[NEW FILE] ' .. f.description
                        findings[#findings + 1] = f
                    end

                    -- Add to tracking
                    fileHashes[resName][file] = fingerprint(content)
                    snapshot.files[file] = true
                end
            end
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

        if i % 30 == 0 then
            Wait(0)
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
-- Get current snapshot stats
-------------------------------------------------------------------------------
-------------------------------------------------------------------------------
-- Cleanup data for a stopped resource (prevent memory leak)
-------------------------------------------------------------------------------
function Integrity.CleanupResource(resName)
    fileHashes[resName] = nil
    fileSnapshots[resName] = nil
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
