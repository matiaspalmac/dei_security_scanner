--[[
    Dei Ecosystem — Shared Utilities
    Locale system + Config validation
    Loaded via shared_scripts before all other scripts
]]

-- Locale System
Locales = Locales or {}
local currentLocale = nil

function _L(key, ...)
    if not currentLocale then
        currentLocale = Locales[Config and Config.Locale or 'es'] or Locales['es'] or {}
    end
    local str = currentLocale[key]
    if not str then return key end
    if select('#', ...) > 0 then
        local ok, result = pcall(string.format, str, ...)
        return ok and result or str
    end
    return str
end

-- Config Validation
function ValidateConfig(schema, resourceName)
    local errors = 0
    for _, rule in ipairs(schema) do
        local value = Config and Config[rule.field]
        if rule.required and value == nil then
            print(('^1[%s ERROR]^0 Config.%s is required but missing'):format(resourceName, rule.field))
            errors = errors + 1
        elseif value ~= nil then
            if rule.type and type(value) ~= rule.type then
                print(('^1[%s ERROR]^0 Config.%s must be %s, got %s'):format(resourceName, rule.field, rule.type, type(value)))
                errors = errors + 1
            end
            if rule.values then
                local valid = false
                for _, v in ipairs(rule.values) do
                    if value == v then valid = true break end
                end
                if not valid then
                    print(('^1[%s ERROR]^0 Config.%s = "%s" is not valid. Expected: %s'):format(
                        resourceName, rule.field, tostring(value), table.concat(rule.values, ', ')))
                    errors = errors + 1
                end
            end
        end
    end
    return errors == 0
end
