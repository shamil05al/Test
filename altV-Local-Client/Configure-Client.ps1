param([string]$GamePath, [string]$Name = 'Player', [string]$Server = '127.0.0.1:7796')
$ErrorActionPreference = 'Stop'
if (-not $GamePath) { $GamePath = Read-Host 'Полный путь к папке GTA V Legacy' }
$GamePath = (Resolve-Path -LiteralPath $GamePath).Path
if (-not (Test-Path -LiteralPath (Join-Path $GamePath 'GTA5.exe'))) { throw 'GTA5.exe не найден в выбранной папке.' }
if ($Name.Length -lt 3 -or $Name.Length -gt 30 -or $Name -match '[\x00-\x1f]') { throw 'Ник должен содержать от 3 до 30 символов.' }
if ($Server -notmatch '^[a-zA-Z0-9.-]+:\d{1,5}$' -or [int]($Server.Split(':')[-1]) -gt 65535 -or [int]($Server.Split(':')[-1]) -lt 1) { throw 'Неверный адрес сервера.' }
function Quote-Toml([string]$Value) { return '"' + $Value.Replace('\','\\').Replace('"','\"') + '"' }
$cache = Join-Path $PSScriptRoot 'cache'
$text = "branch = 'release'`nname = $(Quote-Toml $Name)`ngtapath = $(Quote-Toml $GamePath)`nlastip = $(Quote-Toml $Server)`ncachePath = $(Quote-Toml $cache)`ndebug = false`n"
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'altv.toml'), $text, (New-Object Text.UTF8Encoding $false))
Write-Host 'Настройки сохранены. Игровые файлы не копировались и не изменялись.'
Write-Host 'После перемещения клиента повтори настройку, чтобы обновить путь к кэшу.'

$ini = "[Game]`r`nPath=$GamePath`r`n`r`n[Server]`r`nAddress=$Server`r`n`r`n[Player]`r`nName=$Name`r`n"
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'settings.ini'), $ini, [Text.Encoding]::Unicode)
