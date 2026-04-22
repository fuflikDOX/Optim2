#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Windows 10 Optimizer — полная оптимизация системы с проверкой состояния
.DESCRIPTION
    Скрипт проверяет текущее состояние каждой настройки и применяет только нужные.
    Поддерживает выборочный запуск через параметры.
.NOTES
    Запускать от имени Администратора!
    Автор: Win10 Optimizer
    Версия: 2.0
#>

param(
    [switch]$CheckOnly,        # Только проверить состояние, не применять
    [switch]$Privacy,          # Только приватность
    [switch]$Performance,      # Только производительность
    [switch]$Services,         # Только службы
    [switch]$Bloatware,        # Только удаление мусора
    [switch]$Network,          # Только сеть
    [switch]$All               # Всё (по умолчанию)
)

# Если не указан ни один флаг — запускаем всё
if (-not ($Privacy -or $Performance -or $Services -or $Bloatware -or $Network)) {
    $All = $true
}

# ─────────────────────────────────────────────
#  УТИЛИТЫ
# ─────────────────────────────────────────────

$Results = [System.Collections.Generic.List[object]]::new()
$TotalApplied = 0
$TotalSkipped = 0
$TotalFailed  = 0

function Write-Header {
    param([string]$Title)
    Write-Host "`n$('═' * 60)" -ForegroundColor DarkCyan
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host "$('═' * 60)" -ForegroundColor DarkCyan
}

function Write-Status {
    param([string]$Name, [string]$Status, [string]$Note = "")
    $icon  = switch ($Status) {
        "APPLIED"  { "✔" }
        "SKIPPED"  { "─" }
        "FAILED"   { "✘" }
        "CHECKING" { "?" }
        default    { " " }
    }
    $color = switch ($Status) {
        "APPLIED"  { "Green" }
        "SKIPPED"  { "DarkGray" }
        "FAILED"   { "Red" }
        "CHECKING" { "Yellow" }
        default    { "White" }
    }
    $noteStr = if ($Note) { "  [$Note]" } else { "" }
    Write-Host "  $icon  $Name$noteStr" -ForegroundColor $color
}

function Apply-Tweak {
    param(
        [string]$Name,
        [string]$Group,
        [scriptblock]$Check,    # Возвращает $true если уже настроено
        [scriptblock]$Apply,    # Применяет настройку
        [string]$Note = ""
    )
    
    $alreadyDone = $false
    try { $alreadyDone = & $Check } catch {}

    if ($alreadyDone) {
        Write-Status $Name "SKIPPED" "уже применено"
        $script:TotalSkipped++
        $Results.Add([pscustomobject]@{ Group=$Group; Name=$Name; Status="SKIPPED"; Note="уже применено" })
        return
    }

    if ($CheckOnly) {
        Write-Status $Name "CHECKING" "не применено"
        $Results.Add([pscustomobject]@{ Group=$Group; Name=$Name; Status="NOT_APPLIED"; Note=$Note })
        return
    }

    try {
        & $Apply
        Write-Status $Name "APPLIED" $Note
        $script:TotalApplied++
        $Results.Add([pscustomobject]@{ Group=$Group; Name=$Name; Status="APPLIED"; Note=$Note })
    } catch {
        Write-Status $Name "FAILED" $_.Exception.Message
        $script:TotalFailed++
        $Results.Add([pscustomobject]@{ Group=$Group; Name=$Name; Status="FAILED"; Note=$_.Exception.Message })
    }
}

function Ensure-RegistryPath {
    param([string]$Path)
    if (-not (Test-Path $Path)) {
        New-Item -Path $Path -Force | Out-Null
    }
}

# ─────────────────────────────────────────────
#  БЛОК 1: ПРИВАТНОСТЬ
# ─────────────────────────────────────────────

function Optimize-Privacy {
    Write-Header "ПРИВАТНОСТЬ И ТЕЛЕМЕТРИЯ"

    Apply-Tweak -Name "Отключить телеметрию (DiagTrack)" -Group "Privacy" `
        -Check { (Get-Service -Name DiagTrack -EA SilentlyContinue).StartType -eq 'Disabled' } `
        -Apply {
            Stop-Service -Name DiagTrack -Force -EA SilentlyContinue
            Set-Service  -Name DiagTrack -StartupType Disabled
        }

    Apply-Tweak -Name "Отключить уровень телеметрии (0 = Security)" -Group "Privacy" `
        -Check {
            $v = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" -Name AllowTelemetry -EA SilentlyContinue
            $v.AllowTelemetry -eq 0
        } `
        -Apply {
            Ensure-RegistryPath "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection"
            Set-ItemProperty    "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" -Name AllowTelemetry -Value 0 -Type DWord
        }

    Apply-Tweak -Name "Отключить рекламный ID" -Group "Privacy" `
        -Check {
            $v = Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo" -Name Enabled -EA SilentlyContinue
            $v.Enabled -eq 0
        } `
        -Apply {
            Ensure-RegistryPath "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo"
            Set-ItemProperty    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo" -Name Enabled -Value 0 -Type DWord
        }

    Apply-Tweak -Name "Отключить Cortana" -Group "Privacy" `
        -Check {
            $v = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search" -Name AllowCortana -EA SilentlyContinue
            $v.AllowCortana -eq 0
        } `
        -Apply {
            Ensure-RegistryPath "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search"
            Set-ItemProperty    "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search" -Name AllowCortana -Value 0 -Type DWord
        }

    Apply-Tweak -Name "Отключить Activity History (Timeline)" -Group "Privacy" `
        -Check {
            $v = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name EnableActivityFeed -EA SilentlyContinue
            $v.EnableActivityFeed -eq 0
        } `
        -Apply {
            Ensure-RegistryPath "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System"
            Set-ItemProperty    "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name EnableActivityFeed     -Value 0 -Type DWord
            Set-ItemProperty    "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name PublishUserActivities  -Value 0 -Type DWord
            Set-ItemProperty    "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name UploadUserActivities   -Value 0 -Type DWord
        }

    Apply-Tweak -Name "Отключить отправку рукописного ввода в Microsoft" -Group "Privacy" `
        -Check {
            $v = Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\InputPersonalization" -Name RestrictImplicitInkCollection -EA SilentlyContinue
            $v.RestrictImplicitInkCollection -eq 1
        } `
        -Apply {
            Ensure-RegistryPath "HKCU:\SOFTWARE\Microsoft\InputPersonalization"
            Set-ItemProperty    "HKCU:\SOFTWARE\Microsoft\InputPersonalization" -Name RestrictImplicitInkCollection -Value 1 -Type DWord
            Set-ItemProperty    "HKCU:\SOFTWARE\Microsoft\InputPersonalization" -Name RestrictImplicitTextCollection -Value 1 -Type DWord
        }

    Apply-Tweak -Name "Отключить Location Tracking" -Group "Privacy" `
        -Check {
            $v = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location" -Name Value -EA SilentlyContinue
            $v.Value -eq "Deny"
        } `
        -Apply {
            Ensure-RegistryPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location"
            Set-ItemProperty    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location" -Name Value -Value "Deny"
        }

    Apply-Tweak -Name "Отключить доступ приложений к микрофону" -Group "Privacy" `
        -Check {
            $v = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone" -Name Value -EA SilentlyContinue
            $v.Value -eq "Deny"
        } `
        -Apply {
            Ensure-RegistryPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone"
            Set-ItemProperty    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone" -Name Value -Value "Deny"
        }

    Apply-Tweak -Name "Отключить Customer Experience Improvement (CEIP)" -Group "Privacy" `
        -Check {
            $v = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\SQMClient\Windows" -Name CEIPEnable -EA SilentlyContinue
            $v.CEIPEnable -eq 0
        } `
        -Apply {
            Ensure-RegistryPath "HKLM:\SOFTWARE\Policies\Microsoft\SQMClient\Windows"
            Set-ItemProperty    "HKLM:\SOFTWARE\Policies\Microsoft\SQMClient\Windows" -Name CEIPEnable -Value 0 -Type DWord
        }
}

# ─────────────────────────────────────────────
#  БЛОК 2: ПРОИЗВОДИТЕЛЬНОСТЬ
# ─────────────────────────────────────────────

function Optimize-Performance {
    Write-Header "ПРОИЗВОДИТЕЛЬНОСТЬ"

    Apply-Tweak -Name "Высокопроизводительный план электропитания" -Group "Performance" `
        -Check { (powercfg /getactivescheme) -match '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c' } `
        -Apply { powercfg /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c }

    Apply-Tweak -Name "Отключить визуальные эффекты (максимум производительности)" -Group "Performance" `
        -Check {
            $v = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects" -Name VisualFXSetting -EA SilentlyContinue
            $v.VisualFXSetting -eq 2
        } `
        -Apply {
            Ensure-RegistryPath "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects"
            Set-ItemProperty    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects" -Name VisualFXSetting -Value 2 -Type DWord
        }

    Apply-Tweak -Name "Отключить прозрачность интерфейса" -Group "Performance" `
        -Check {
            $v = Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize" -Name EnableTransparency -EA SilentlyContinue
            $v.EnableTransparency -eq 0
        } `
        -Apply {
            Ensure-RegistryPath "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize"
            Set-ItemProperty    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize" -Name EnableTransparency -Value 0 -Type DWord
        }

    Apply-Tweak -Name "Отключить анимации окон" -Group "Performance" `
        -Check {
            $v = Get-ItemProperty "HKCU:\Control Panel\Desktop\WindowMetrics" -Name MinAnimate -EA SilentlyContinue
            $v.MinAnimate -eq "0"
        } `
        -Apply {
            Set-ItemProperty "HKCU:\Control Panel\Desktop\WindowMetrics" -Name MinAnimate -Value "0"
            Set-ItemProperty "HKCU:\Control Panel\Desktop" -Name MenuShowDelay -Value "0"
        }

    Apply-Tweak -Name "Включить аппаратное ускорение планировщика GPU" -Group "Performance" `
        -Check {
            $v = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers" -Name HwSchMode -EA SilentlyContinue
            $v.HwSchMode -eq 2
        } `
        -Apply {
            Ensure-RegistryPath "HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers"
            Set-ItemProperty    "HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers" -Name HwSchMode -Value 2 -Type DWord
        }

    Apply-Tweak -Name "Отключить Game DVR / Xbox Game Bar" -Group "Performance" `
        -Check {
            $v = Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR" -Name AppCaptureEnabled -EA SilentlyContinue
            $v.AppCaptureEnabled -eq 0
        } `
        -Apply {
            Ensure-RegistryPath "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR"
            Set-ItemProperty    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR" -Name AppCaptureEnabled -Value 0 -Type DWord
            Ensure-RegistryPath "HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR"
            Set-ItemProperty    "HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR" -Name AllowGameDVR -Value 0 -Type DWord
        }

    Apply-Tweak -Name "Отключить автодефрагментацию SSD (если SSD)" -Group "Performance" `
        -Check {
            $ssd = Get-PhysicalDisk | Where-Object { $_.MediaType -eq 'SSD' }
            if (-not $ssd) { return $true }  # нет SSD — пропустить
            $task = Get-ScheduledTask -TaskName "ScheduledDefrag" -EA SilentlyContinue
            $task.State -eq "Disabled"
        } `
        -Apply {
            Disable-ScheduledTask -TaskName "ScheduledDefrag" -TaskPath "\Microsoft\Windows\Defrag\" -EA SilentlyContinue
        }

    Apply-Tweak -Name "Отключить Hibernate (экономия места)" -Group "Performance" `
        -Check { -not (Test-Path "$env:SystemDrive\hiberfil.sys") } `
        -Apply { powercfg /hibernate off }

    Apply-Tweak -Name "Настроить приоритет процессора для программ (не фона)" -Group "Performance" `
        -Check {
            $v = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\PriorityControl" -Name Win32PrioritySeparation -EA SilentlyContinue
            $v.Win32PrioritySeparation -eq 38
        } `
        -Apply {
            Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\PriorityControl" -Name Win32PrioritySeparation -Value 38 -Type DWord
        }

    Apply-Tweak -Name "Отключить Prefetch/Superfetch (для SSD)" -Group "Performance" `
        -Check {
            $v = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters" -Name EnablePrefetcher -EA SilentlyContinue
            $v.EnablePrefetcher -eq 0
        } `
        -Apply {
            $path = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters"
            Set-ItemProperty $path -Name EnablePrefetcher   -Value 0 -Type DWord
            Set-ItemProperty $path -Name EnableSuperfetch   -Value 0 -Type DWord
            Stop-Service -Name SysMain -Force -EA SilentlyContinue
            Set-Service  -Name SysMain -StartupType Disabled -EA SilentlyContinue
        }
}

# ─────────────────────────────────────────────
#  БЛОК 3: СЛУЖБЫ
# ─────────────────────────────────────────────

function Optimize-Services {
    Write-Header "ОТКЛЮЧЕНИЕ ЛИШНИХ СЛУЖБ"

    $servicesToDisable = @(
        @{ Name = "DiagTrack";           Desc = "Телеметрия Connected User Experiences" },
        @{ Name = "dmwappushservice";    Desc = "WAP Push Message Routing" },
        @{ Name = "MapsBroker";          Desc = "Загрузчик карт" },
        @{ Name = "lfsvc";              Desc = "Служба геолокации" },
        @{ Name = "SharedAccess";        Desc = "Общий доступ к интернет-подключению" },
        @{ Name = "TrkWks";             Desc = "Клиент отслеживания изменённых связей" },
        @{ Name = "WbioSrvc";           Desc = "Биометрическая служба Windows" },
        @{ Name = "WMPNetworkSvc";      Desc = "Служба сети Windows Media Player" },
        @{ Name = "icssvc";             Desc = "Windows Mobile Hotspot" },
        @{ Name = "PcaSvc";             Desc = "Помощник совместимости программ" },
        @{ Name = "RemoteRegistry";      Desc = "Удалённый реестр" },
        @{ Name = "XblAuthManager";      Desc = "Xbox Live Auth Manager" },
        @{ Name = "XblGameSave";         Desc = "Xbox Live Game Save" },
        @{ Name = "XboxNetApiSvc";       Desc = "Xbox Live Networking Service" },
        @{ Name = "XboxGipSvc";          Desc = "Xbox Accessory Management" },
        @{ Name = "RetailDemo";          Desc = "Служба демонстрационного режима" },
        @{ Name = "Fax";                Desc = "Факс" },
        @{ Name = "TabletInputService";  Desc = "Служба ввода планшета" }
    )

    foreach ($svc in $servicesToDisable) {
        Apply-Tweak -Name "Отключить: $($svc.Desc)" -Group "Services" `
            -Check {
                $s = Get-Service -Name $svc.Name -EA SilentlyContinue
                (-not $s) -or ($s.StartType -eq 'Disabled')
            } `
            -Apply {
                $s = Get-Service -Name $svc.Name -EA SilentlyContinue
                if ($s) {
                    Stop-Service -Name $svc.Name -Force -EA SilentlyContinue
                    Set-Service  -Name $svc.Name -StartupType Disabled
                }
            }
    }
}

# ─────────────────────────────────────────────
#  БЛОК 4: BLOATWARE
# ─────────────────────────────────────────────

function Remove-Bloatware {
    Write-Header "УДАЛЕНИЕ BLOATWARE"

    $bloatApps = @(
        "Microsoft.3DBuilder",
        "Microsoft.BingFinance",
        "Microsoft.BingNews",
        "Microsoft.BingSports",
        "Microsoft.BingWeather",
        "Microsoft.GetHelp",
        "Microsoft.Getstarted",
        "Microsoft.MicrosoftOfficeHub",
        "Microsoft.MicrosoftSolitaireCollection",
        "Microsoft.MixedReality.Portal",
        "Microsoft.OneConnect",
        "Microsoft.People",
        "Microsoft.Print3D",
        "Microsoft.SkypeApp",
        "Microsoft.Wallet",
        "Microsoft.WindowsFeedbackHub",
        "Microsoft.Xbox.TCUI",
        "Microsoft.XboxApp",
        "Microsoft.XboxGameOverlay",
        "Microsoft.XboxIdentityProvider",
        "Microsoft.XboxSpeechToTextOverlay",
        "Microsoft.ZuneMusic",
        "Microsoft.ZuneVideo",
        "king.com.CandyCrushSaga",
        "king.com.CandyCrushSodaSaga",
        "king.com.BubbleWitch3Saga",
        "Microsoft.Disney"
    )

    foreach ($app in $bloatApps) {
        Apply-Tweak -Name "Удалить: $app" -Group "Bloatware" `
            -Check { -not (Get-AppxPackage -Name $app -EA SilentlyContinue) } `
            -Apply {
                Get-AppxPackage -Name $app -AllUsers -EA SilentlyContinue | Remove-AppxPackage -EA SilentlyContinue
                Get-AppxProvisionedPackage -Online -EA SilentlyContinue | Where-Object { $_.PackageName -like "*$app*" } | Remove-AppxProvisionedPackage -Online -EA SilentlyContinue
            }
    }
}

# ─────────────────────────────────────────────
#  БЛОК 5: СЕТЬ
# ─────────────────────────────────────────────

function Optimize-Network {
    Write-Header "ОПТИМИЗАЦИЯ СЕТИ"

    Apply-Tweak -Name "Отключить throttling сети для фоновых задач" -Group "Network" `
        -Check {
            $v = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile" -Name NetworkThrottlingIndex -EA SilentlyContinue
            $v.NetworkThrottlingIndex -eq 0xFFFFFFFF
        } `
        -Apply {
            Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile" -Name NetworkThrottlingIndex -Value 0xFFFFFFFF -Type DWord
        }

    Apply-Tweak -Name "Отключить автонастройку TCP (если проблемы со скоростью)" -Group "Network" `
        -Check { (netsh int tcp show global) -match 'disabled' } `
        -Apply { netsh int tcp set global autotuninglevel=normal | Out-Null }

    Apply-Tweak -Name "Включить RSS (Receive Side Scaling)" -Group "Network" `
        -Check { (netsh int tcp show global) -match 'RSS\s*:\s*enabled' } `
        -Apply { netsh int tcp set global rss=enabled | Out-Null }

    Apply-Tweak -Name "Отключить Nagle Algorithm (низкая задержка)" -Group "Network" `
        -Check {
            $ifaces = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\*" -Name TcpAckFrequency -EA SilentlyContinue
            $ifaces -ne $null
        } `
        -Apply {
            $ifacePath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
            Get-ChildItem $ifacePath | ForEach-Object {
                Set-ItemProperty $_.PSPath -Name TcpAckFrequency -Value 1 -Type DWord -EA SilentlyContinue
                Set-ItemProperty $_.PSPath -Name TCPNoDelay      -Value 1 -Type DWord -EA SilentlyContinue
            }
        }

    Apply-Tweak -Name "Отключить Windows Connect Now (WLAN AutoConfig)" -Group "Network" `
        -Check {
            $v = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\UI" -Name DisableWcnUi -EA SilentlyContinue
            $v.DisableWcnUi -eq 1
        } `
        -Apply {
            Ensure-RegistryPath "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\UI"
            Set-ItemProperty    "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\UI" -Name DisableWcnUi -Value 1 -Type DWord
        }
}

# ─────────────────────────────────────────────
#  ТОЧКА ВХОДА
# ─────────────────────────────────────────────

Clear-Host
Write-Host @"
╔══════════════════════════════════════════════════════════╗
║         WINDOWS 10 OPTIMIZER  v2.0                      ║
║         Проверка состояния + Применение настроек        ║
╚══════════════════════════════════════════════════════════╝
"@ -ForegroundColor Cyan

if ($CheckOnly) {
    Write-Host "  РЕЖИМ: Только проверка (изменения НЕ применяются)`n" -ForegroundColor Yellow
} else {
    Write-Host "  РЕЖИМ: Полная оптимизация`n" -ForegroundColor Green
}

$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

if ($All -or $Privacy)     { Optimize-Privacy }
if ($All -or $Performance) { Optimize-Performance }
if ($All -or $Services)    { Optimize-Services }
if ($All -or $Bloatware)   { Remove-Bloatware }
if ($All -or $Network)     { Optimize-Network }

$stopwatch.Stop()

# ─── ИТОГОВЫЙ ОТЧЁТ ───
Write-Host "`n$('═' * 60)" -ForegroundColor DarkCyan
Write-Host "  ИТОГ" -ForegroundColor White
Write-Host "$('═' * 60)" -ForegroundColor DarkCyan
Write-Host "  ✔  Применено :  $TotalApplied" -ForegroundColor Green
Write-Host "  ─  Пропущено :  $TotalSkipped  (уже было настроено)" -ForegroundColor DarkGray
Write-Host "  ✘  Ошибок    :  $TotalFailed"  -ForegroundColor Red
Write-Host "  ⏱  Время     :  $($stopwatch.Elapsed.TotalSeconds.ToString('F1')) сек" -ForegroundColor Cyan

# Сохранить отчёт
$reportPath = "$env:USERPROFILE\Desktop\Win10-Optimize-Report.csv"
$Results | Export-Csv -Path $reportPath -NoTypeInformation -Encoding UTF8
Write-Host "`n  📄 Отчёт сохранён: $reportPath" -ForegroundColor Yellow

if (-not $CheckOnly -and $TotalApplied -gt 0) {
    Write-Host "`n  ⚠  Рекомендуется ПЕРЕЗАГРУЗКА для применения всех изменений." -ForegroundColor Yellow
    $restart = Read-Host "`n  Перезагрузить сейчас? (y/n)"
    if ($restart -eq 'y') { Restart-Computer -Force }
}

Write-Host ""
