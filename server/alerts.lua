Alerts = {}

local LOG_LEVELS = { DEBUG = 1, INFO = 2, WARN = 3, ERROR = 4 }
local currentLogLevel = LOG_LEVELS[Config.LogLevel] or LOG_LEVELS.INFO
local alertCooldowns = {}
local alertCooldownCleanupTimer = 0
local logBuffer = {}

-------------------------------------------------------------------------------
-- Periodic cleanup to prevent memory leak in alertCooldowns
-------------------------------------------------------------------------------
local function cleanupCooldowns()
    local now = os.time()
    if now - alertCooldownCleanupTimer < 60 then return end
    alertCooldownCleanupTimer = now

    local expired = {}
    for key, timestamp in pairs(alertCooldowns) do
        if now - timestamp > Config.Webhook.alertCooldown * 2 then
            expired[#expired + 1] = key
        end
    end
    for _, key in ipairs(expired) do
        alertCooldowns[key] = nil
    end
end

local RESOURCE_NAME = GetCurrentResourceName()
local PREFIX = '^3[DEI-SECURITY]^0'
local VERSION = GetResourceMetadata(RESOURCE_NAME, 'version', 0) or 'unknown'

-------------------------------------------------------------------------------
-- Internal logging
-------------------------------------------------------------------------------
local function getTimestamp()
    return os.date('%Y-%m-%d %H:%M:%S')
end

local function shouldLog(level)
    return (LOG_LEVELS[level] or 0) >= currentLogLevel
end

local function colorForSeverity(severity)
    if severity == 'CRITICAL' then return '^1'
    elseif severity == 'HIGH' then return '^3'
    elseif severity == 'WARN' or severity == 'MEDIUM' then return '^3'
    elseif severity == 'INFO' or severity == 'LOW' then return '^5'
    elseif severity == 'DEBUG' then return '^2'
    else return '^0' end
end

function Alerts.Log(level, message, data)
    if not shouldLog(level) then return end

    local timestamp = getTimestamp()
    local color = colorForSeverity(level)
    print(('%s %s[%s]^0 %s'):format(PREFIX, color, level, message))

    if Config.LogToFile then
        logBuffer[#logBuffer + 1] = {
            timestamp = timestamp,
            level = level,
            message = message,
            data = data,
        }

        if #logBuffer >= 50 then
            Alerts.FlushLogs()
        end
    end
end

function Alerts.Debug(msg, data) Alerts.Log('DEBUG', msg, data) end
function Alerts.Info(msg, data) Alerts.Log('INFO', msg, data) end
function Alerts.Warn(msg, data) Alerts.Log('WARN', msg, data) end
function Alerts.Error(msg, data) Alerts.Log('ERROR', msg, data) end

-------------------------------------------------------------------------------
-- Flush log buffer to file
-------------------------------------------------------------------------------
function Alerts.FlushLogs()
    if #logBuffer == 0 then return end

    local existing = LoadResourceFile(RESOURCE_NAME, 'scanner_log.json')
    local logs = {}

    if existing and existing ~= '' then
        local ok, parsed = pcall(json.decode, existing)
        if ok and type(parsed) == 'table' then
            logs = parsed
        end
    end

    for _, entry in ipairs(logBuffer) do
        logs[#logs + 1] = entry
    end

    -- Rotate if too many entries
    if #logs > Config.MaxLogEntries then
        local overflow = #logs - Config.MaxLogEntries
        local trimmed = {}
        for i = overflow + 1, #logs do
            trimmed[#trimmed + 1] = logs[i]
        end
        logs = trimmed
    end

    local ok, encoded = pcall(json.encode, logs)
    if ok then
        SaveResourceFile(RESOURCE_NAME, 'scanner_log.json', encoded, -1)
    end

    logBuffer = {}
end

-------------------------------------------------------------------------------
-- Threat alert (console + Discord)
-------------------------------------------------------------------------------
function Alerts.Threat(severity, resource, file, description, details)
    -- File names and excerpts are attacker-controlled: no control bytes in the console.
    file = file and file:gsub('%c', '?') or nil
    details = details and details:gsub('%c', ' ') or nil

    cleanupCooldowns()

    local alertKey = ('%s:%s:%s'):format(resource, file or '', description)
    local now = os.time()

    if alertCooldowns[alertKey] and (now - alertCooldowns[alertKey]) < Config.Webhook.alertCooldown then
        return -- Cooldown active
    end
    alertCooldowns[alertKey] = now

    -- Console output
    local color = colorForSeverity(severity)
    print(('%s %s[%s THREAT]^0 Resource: ^4%s^0 | File: ^4%s^0'):format(
        PREFIX, color, severity, resource, file or 'N/A'
    ))
    print(('%s   %s'):format(PREFIX, description))
    if details then
        print(('%s   Details: %s'):format(PREFIX, details))
    end

    -- Log to file
    Alerts.Log('WARN', ('THREAT [%s] %s — %s: %s'):format(severity, resource, file or 'N/A', description), {
        severity = severity,
        resource = resource,
        file = file,
        description = description,
        details = details,
    })

    -- Discord webhook
    if Config.Webhook.enabled and Config.Webhook.url ~= '' then
        Alerts.SendWebhook(severity, resource, file, description, details)
    end
end

-------------------------------------------------------------------------------
-- Discord webhook
-------------------------------------------------------------------------------
-- Discord rejects the whole message when a field exceeds 1024 characters.
local function clip(text, max)
    text = tostring(text):gsub('`', "'")
    return #text > max and (text:sub(1, max - 3):gsub('[\194-\244]?[\128-\191]*$', '', 1) .. '...') or text
end

local function post(embed)
    embed.timestamp = os.date('!%Y-%m-%dT%H:%M:%SZ')
    embed.footer = { text = 'Dei Security Scanner v' .. VERSION }

    PerformHttpRequest(Config.Webhook.url, function(status)
        if status ~= 200 and status ~= 204 then
            Alerts.Warn(('Webhook delivery failed with status %s'):format(tostring(status)))
        end
    end, 'POST', json.encode({
        username = Config.Webhook.botName,
        avatar_url = Config.Webhook.avatarUrl ~= '' and Config.Webhook.avatarUrl or nil,
        allowed_mentions = { parse = {} },
        embeds = { embed },
    }), { ['Content-Type'] = 'application/json' })
end

function Alerts.SendWebhook(severity, resource, file, description, details)
    local fields = {
        { name = 'Severity', value = severity, inline = true },
        { name = 'Resource', value = ('`%s`'):format(clip(resource, 200)), inline = true },
    }
    if file then
        fields[#fields + 1] = { name = 'File', value = ('`%s`'):format(clip(file, 500)), inline = true }
    end
    fields[#fields + 1] = { name = 'Description', value = clip(description, 1000), inline = false }
    if details then
        fields[#fields + 1] = { name = 'Details', value = ('```\n%s\n```'):format(clip(details, 1000)), inline = false }
    end

    post({
        title = ('\xF0\x9F\x9B\xA1\xEF\xB8\x8F Security Alert — %s'):format(severity),
        color = Config.Webhook.colors[severity] or Config.Webhook.colors.INFO,
        fields = fields,
    })
end

-------------------------------------------------------------------------------
-- Scan summary (for full scan results)
-------------------------------------------------------------------------------
local lastSummary = nil

function Alerts.ScanSummary(results)
    local counts = { CRITICAL = 0, HIGH = 0, MEDIUM = 0, LOW = 0 }
    for _, finding in ipairs(results) do
        local sev = finding.severity or 'LOW'
        counts[sev] = (counts[sev] or 0) + 1
    end

    local total = counts.CRITICAL + counts.HIGH + counts.MEDIUM + counts.LOW
    print(('%s ^2=== Scan Complete ===^0'):format(PREFIX))
    print(('%s   Total findings: %d (^1%d CRITICAL^0, ^3%d HIGH^0, ^3%d MEDIUM^0, ^5%d LOW^0)'):format(
        PREFIX, total, counts.CRITICAL, counts.HIGH, counts.MEDIUM, counts.LOW
    ))

    -- A periodic scan that found the same as last time is not worth a message.
    local signature = table.concat({ counts.CRITICAL, counts.HIGH, counts.MEDIUM, counts.LOW }, ':')
    local changed = signature ~= lastSummary
    lastSummary = signature

    if Config.Webhook.enabled and Config.Webhook.url ~= '' and total > 0 and changed then
        local fields = {
            { name = 'CRITICAL', value = tostring(counts.CRITICAL), inline = true },
            { name = 'HIGH', value = tostring(counts.HIGH), inline = true },
            { name = 'MEDIUM', value = tostring(counts.MEDIUM), inline = true },
            { name = 'LOW', value = tostring(counts.LOW), inline = true },
            { name = 'Total', value = tostring(total), inline = true },
        }

        -- Three findings always fit in one 1024-character field
        local topFindings = {}
        for i = 1, math.min(3, #results) do
            local f = results[i]
            topFindings[#topFindings + 1] = ('**[%s]** `%s` / `%s`\n%s'):format(
                f.severity, clip(f.resource, 60), clip(f.file or 'N/A', 80), clip(f.description, 120)
            )
        end

        if #topFindings > 0 then
            fields[#fields + 1] = {
                name = 'Top Findings',
                value = table.concat(topFindings, '\n\n'),
                inline = false,
            }
        end

        local color = counts.CRITICAL > 0 and Config.Webhook.colors.CRITICAL
            or counts.HIGH > 0 and Config.Webhook.colors.HIGH
            or Config.Webhook.colors.INFO

        post({
            title = '\xF0\x9F\x94\x8D Scan Summary',
            color = color,
            fields = fields,
        })
    end

    return counts
end
