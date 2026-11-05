# Hermes Cybersecurity Hunting OS

Windows-native Hunting OS layer for Hermes Desktop.

## Includes
- SOUL.md
- AGENTS.md
- 8 cybersecurity skills
- state JSON schemas
- security library
- hunting workflows
- PowerShell installer

## Important
The installer targets `%USERPROFILE%\.hermes\hunting-os` and intentionally does not overwrite `%LOCALAPPDATA%\hermes\config.yaml`, Hermes profiles, or the installed application.

## Install
Open PowerShell in this folder and run:

`powershell -ExecutionPolicy Bypass -File .\INSTALL.ps1`
