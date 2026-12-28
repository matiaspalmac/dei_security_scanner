std = 'lua54'
max_line_length = false
unused = false
unused_args = false
redefined = false
allow_defined = true
allow_defined_top = true
ignore = { '2..', '4..', '5..', '6..' }

globals = { 'Config', 'Scanner', 'Alerts', 'Integrity', 'Monitor', 'Protection', 'Locales', 'L' }

read_globals = {
    'Citizen', 'exports', 'PerformHttpRequest', 'GetCurrentResourceName', 'GetResourceState',
    'GetResourceMetadata', 'GetNumResourceMetadata', 'GetNumResources', 'GetResourceByFindIndex',
    'LoadResourceFile', 'SaveResourceFile', 'GetConvar', 'AddStateBagChangeHandler',
    'GetPlayerFromStateBagName', 'GetPlayerIdentifiers', 'DropPlayer', 'CancelEvent', 'RegisterCommand',
    'AddEventHandler', 'RegisterNetEvent', 'TriggerEvent', 'CreateThread', 'Wait',
    'json', 'source', 'GetGameTimer',
}
