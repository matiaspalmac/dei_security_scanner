fx_version 'cerulean'
lua54 'yes'
game 'gta5'

name 'dei_security_scanner'
author 'Dei'
version '1.3.0'
description 'Runtime security scanner — backdoor detection, file integrity monitoring, convar protection, and threat alerting for FiveM servers'

shared_scripts {
    'shared/utils.lua',
    'locales/*.lua',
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
