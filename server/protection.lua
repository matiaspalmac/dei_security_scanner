-- Active state-bag crash protection.
-- The known crash exploit floods a player/entity state bag with many large
-- payloads, which the server must network to everyone nearby. This module
-- watches client-originated state-bag changes and drops abusers. It complements
-- (does not replace) the rateLimiter_stateBag_rate/burst convars.

Protection = {}

local cfg = Config.StateBagProtection

if not cfg or not cfg.enabled then
    return
end

local counts = {} -- [src] = { n = changes, t = window start (ms) }

local function valueSize(value)
    local t = type(value)
    if t == 'string' then
        return #value
    elseif t == 'table' then
        local ok, enc = pcall(json.encode, value)
        if ok and enc then return #enc end
    elseif t == 'number' or t == 'boolean' then
        return 8
    end
    return 0
end

local function punish(src, severity, bagName, reason)
    Alerts.Threat(severity, 'statebag', bagName, reason, nil)
    if cfg.action == 'kick' then
        pcall(DropPlayer, tostring(src), cfg.kickMessage)
    end
end

-- nil (not '') is the documented "no filter" value for both keyFilter and
-- bagFilter. An empty string is an undocumented filter value, and the failure
-- mode here is silent: a handler that never fires looks exactly like a server
-- with no state-bag abuse.
AddStateBagChangeHandler(nil, nil, function(bagName, key, value, _reserved, replicated)
    if not bagName then return end

    -- Only police client-originated changes. `replicated` is false for a change
    -- the SERVER made, and the server legitimately writes large values (inventory
    -- sync, character data) to a player's bag. Without this, a normal server-side
    -- write to Player(src).state would kick that player.
    if replicated == false then return end

    -- Resolve the owning player
    local src = GetPlayerFromStateBagName(bagName)
    if not src or src == 0 then return end

    -- 1) Oversized single value
    local size = valueSize(value)
    if size > cfg.maxValueBytes then
        punish(src, 'CRITICAL', bagName,
            ('Oversized state bag value: %d bytes (key %s) from src %d'):format(size, tostring(key), src))
        return
    end

    -- 2) Flood rate per source
    local now = GetGameTimer()
    local c = counts[src]
    if not c or (now - c.t) > 1000 then
        counts[src] = { n = 1, t = now }
    else
        c.n = c.n + 1
        if c.n > cfg.maxChangesPerSec then
            punish(src, 'HIGH', bagName,
                ('State bag flood: %d changes/s from src %d'):format(c.n, src))
            counts[src] = { n = 0, t = now } -- reset window after action
        end
    end
end)

AddEventHandler('playerDropped', function()
    counts[source] = nil
end)

CreateThread(function()
    Wait(600)
    Alerts.Info(('State-bag protection active (max %d bytes, %d/s, action=%s)')
        :format(cfg.maxValueBytes, cfg.maxChangesPerSec, cfg.action))
end)
