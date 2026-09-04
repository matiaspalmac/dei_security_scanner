fx_version 'cerulean'
lua54 'yes'
game 'gta5'

name 'dei_security_scanner'
author 'Dei'
version '1.3.1'
description 'Runtime security scanner — backdoor detection, file integrity monitoring, convar protection, and threat alerting for FiveM servers'

-- Explicit file list, no wildcards. A wildcard in an EXECUTABLE script block
-- loads whatever is dropped in the directory, which is the injection vector this
-- resource exists to detect. It warns about them in other resources; it does not
-- get to use one itself.
shared_scripts {
    'shared/utils.lua',
    'locales/en.lua',
    'locales/es.lua',
    'config.lua',
}

server_scripts {
    'server/alerts.lua',
    'server/scanner.lua',
    'server/integrity.lua',
    'server/monitor.lua',
    'server/protection.lua',
    'server/main.lua',
}
