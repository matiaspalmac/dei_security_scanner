Integrity = {}

local RESOURCE_NAME = GetCurrentResourceName()
local fileHashes = {}     -- [resource][file] = hash
local fileSnapshots = {}  -- [resource] = { files = {name=true}, timestamp = os.time() }

-------------------------------------------------------------------------------
-- Simple hash function (djb2)
-- We can't use crypto libs, but djb2 is sufficient for change detection
-------------------------------------------------------------------------------
local function djb2Hash(str)
    if not str then return 0 end
    local hash = 5381
    for i = 1, #str do
        hash = ((hash << 5) + hash + str:byte(i)) & 0xFFFFFFFF
    end
    return hash
end

-------------------------------------------------------------------------------
-- Get all declared files for a resource from metadata
-------------------------------------------------------------------------------
local function getResourceFiles(resName)
    local files = {}
    local metaKeys = { 'server_script', 'client_script', 'shared_script', 'file' }

    for _, key in ipairs(metaKeys) do
        local count = GetNumResourceMetadata(resName, key)
        if count and count > 0 then
            for i = 0, count - 1 do
                local f = GetResourceMetadata(resName, key, i)
                if f and f ~= '' and not f:find('%*') then
                    files[#files + 1] = f
                end
            end
        end
    end

    -- Always include manifest
    files[#files + 1] = 'fxmanifest.lua'
    files[#files + 1] = '__resource.lua'

    return files
end

-------------------------------------------------------------------------------
-- Build snapshot for a single resource
-------------------------------------------------------------------------------
function Integrity.SnapshotResource(resName)
    if Config.WhitelistedResources[resName] then return end

    local state = GetResourceState(resName)
    if state ~= 'started' and state ~= 'starting' then return end

    fileHashes[resName] = fileHashes[resName] or {}

    local files = getResourceFiles(resName)
    local snapshot = { files = {}, timestamp = os.time() }

    for _, file in ipairs(files) do
        local content = LoadResourceFile(resName, file)
        if content then
            local hash = djb2Hash(content)
            fileHashes[resName][file] = hash
            snapshot.files[file] = true
        end
    end

    fileSnapshots[resName] = snapshot
    Alerts.Debug(('Snapshot taken for %s: %d files'):format(resName, #files))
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

    Alerts.Info(('Integrity baseline built: %d resources indexed'):format(count))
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
            local currentHash = djb2Hash(currentContent)
            if currentHash ~= originalHash then
                findings[#findings + 1] = {
                    severity = 'HIGH',
                    resource = resName,
                    file = file,
                    description = 'File modified since last snapshot — possible runtime injection',
                    content = ('Hash changed: %u -> %u'):format(originalHash, currentHash),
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
                    fileHashes[resName][file] = djb2Hash(content)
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
