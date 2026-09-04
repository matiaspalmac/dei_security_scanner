-- Validates every detection pattern in config.lua.
--
-- Lua patterns are only compiled when they are first used, so a malformed one
-- would surface at runtime — inside a security scanner, on a live server, while
-- scanning a resource. This makes that a build failure instead.
--
-- Two checks per pattern:
--   1. It compiles (string.find does not raise).
--   2. It does not match a corpus of deliberately benign code. An IOC that fires
--      on ordinary resource code is worse than a missing one: it trains the
--      operator to ignore the scanner.
--
-- Run: lua .github/pattern-check.lua

local ok, err = pcall(dofile, 'config.lua')
if not ok then
    io.stderr:write('failed to load config.lua: ' .. tostring(err) .. '\n')
    os.exit(1)
end

-- Ordinary, non-malicious content a real server would contain.
local BENIGN = {
    [[local ESX = exports['es_extended']:getSharedObject()]],
    [[RegisterNetEvent('shop:buy', function(itemId, qty) local src = source end)]],
    [[MySQL.query('SELECT * FROM users WHERE identifier = ?', { id })]],
    [[PerformHttpRequest(webhook, function() end, 'POST', json.encode(payload))]],
    [[local players = GetPlayers()  -- registerServer helper]],
    [[function getServerPlayers() return GetPlayers() end]],
    [[TriggerClientEvent('chat:addMessage', -1, { args = { 'hi' } })]],
    [[Config.Items = { water = { label = 'Water', price = 5 } }]],
    [[{ "name": "my-nui", "dependencies": { "react": "^19", "zustand": "^4" } }]],
    [[{ "scripts": { "build": "tsc && vite build", "start": "vite" } }]],
    [[{ "devDependencies": { "typescript": "^5", "vite": "^5" } }]],
    [[local point = lib.points.new({ coords = vec3(1,2,3), distance = 20.0 })]],
    [[SetResourceKvp('myres_prefs', json.encode({ theme = 'dark' }))]],
    [[AddEventHandler('playerDropped', function() cooldowns[source] = nil end)]],
    [[print(('[%s] started'):format(GetCurrentResourceName()))]],
}

local invalid, falsePositives, count = 0, 0, 0

local function check(label, pattern)
    if type(pattern) ~= 'string' then return end
    count = count + 1

    if not pcall(string.find, 'probe string', pattern) then
        io.stderr:write(('INVALID PATTERN  %s\n  %s\n'):format(label, pattern))
        invalid = invalid + 1
        return
    end

    for _, sample in ipairs(BENIGN) do
        local ok, found = pcall(string.find, sample, pattern)
        if ok and found then
            io.stderr:write(('FALSE POSITIVE   %s\n  pattern: %s\n  matched: %s\n')
                :format(label, pattern, sample))
            falsePositives = falsePositives + 1
            return
        end
    end
end

-- Array-of-tables: { pattern = ..., description = ... }
for i, entry in ipairs(Config.MalwarePatterns or {}) do
    check(('MalwarePatterns[%d] (%s)'):format(i, entry.description or '?'), entry.pattern)
end

-- Arrays of plain pattern strings
for i, pattern in ipairs(Config.SuspiciousURLPatterns or {}) do
    check(('SuspiciousURLPatterns[%d]'):format(i), pattern)
end
for i, pattern in ipairs(Config.ContextSensitivePatterns or {}) do
    check(('ContextSensitivePatterns[%d]'):format(i), pattern)
end

-- Map: [hex string] = label. Keys are the patterns, so ipairs would skip all of them.
for pattern, label in pairs(Config.HexSignatures or {}) do
    check(('HexSignatures (%s)'):format(label), pattern)
end

-- Domains and IPs are matched with find(needle, 1, true) — a plain substring
-- search — so Lua magic characters in them are harmless. What is NOT harmless:
-- scanner.lua lowercases the line before matching domains, so any entry
-- carrying an uppercase character can never match anything. Duplicates and
-- blanks are silent dead weight in a list that is scanned per line, per file.
local listIssues = 0

local function checkLiteralList(name, list, mustBeLowercase)
    local seen = {}
    for i, value in ipairs(list or {}) do
        count = count + 1
        if type(value) ~= 'string' or value == '' then
            io.stderr:write(('EMPTY ENTRY      %s[%d]\n'):format(name, i))
            listIssues = listIssues + 1
        else
            if mustBeLowercase and value ~= value:lower() then
                io.stderr:write(('UNREACHABLE      %s[%d] %q has uppercase; matching is done against a lowercased line so it can never fire\n')
                    :format(name, i, value))
                listIssues = listIssues + 1
            end
            if seen[value] then
                io.stderr:write(('DUPLICATE        %s[%d] %q\n'):format(name, i, value))
                listIssues = listIssues + 1
            end
            seen[value] = true
        end
    end
end

checkLiteralList('MaliciousDomains', Config.MaliciousDomains, true)
checkLiteralList('MaliciousIPs', Config.MaliciousIPs, false)

print(('checked %d patterns and literals'):format(count))

if invalid > 0 or falsePositives > 0 or listIssues > 0 then
    io.stderr:write(('\n%d invalid, %d false positives, %d list issues\n')
        :format(invalid, falsePositives, listIssues))
    os.exit(1)
end

print('all patterns compile, none fire on the benign corpus, all literals reachable')
