# dei_security_scanner

Dei Ecosystem — Runtime Security Scanner

## Features
- Backdoor detection across all running resources
- File integrity monitoring with hash comparison
- Convar protection against unauthorized changes
- Threat alerting via server console and Discord webhooks
- Configurable scan intervals and sensitivity levels

## Dependencies
- None (standalone server-side resource)

## Installation
1. Add `ensure dei_security_scanner` to server.cfg
2. Configure `config.lua` with your webhook URLs and scan preferences

## Configuration
See `config.lua` for all options including scan frequency, alert thresholds, and webhook settings.
