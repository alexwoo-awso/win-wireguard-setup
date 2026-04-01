[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet(
        'Interactive',
        'InstallWireGuard',
        'UpdateWireGuard',
        'SetupTunnel',
        'ImportTunnel',
        'AddTunnel',
        'ListTunnels',
        'EditTunnel',
        'ConfigureService',
        'DeleteTunnel',
        'Remove',
        'Purge'
    )]
    [string]$Action = 'Interactive',

    [string]$TunnelName,
    [string]$ClientPrivateKey,
    [string]$ClientAddress,
    [string]$ServerPublicKey,
    [string]$PresharedKey,
    [string]$ServerEndpoint,
    [string]$AllowedIPs,
    [string]$DNS,
    [int]$PersistentKeepalive = 25,
    [string]$ConfigPath,
    [string]$ImportConfigText,
    [switch]$ExportServerConfig,
    [string]$ServerExportPath,
    [string]$WireGuardVersion,
    [string]$WireGuardDownloadUrl,
    [switch]$SkipWireGuardInstall,
    [switch]$SkipServiceInstall,
    [switch]$GeneratePrivateKey,
    [switch]$GeneratePresharedKey,
    [switch]$ListServicesOnly,
    [switch]$OpenEditor,
    [switch]$ConfigureExistingService,
    [switch]$RemoveService,
    [switch]$RemoveConfig,
    [switch]$RemoveWireGuard,
    [switch]$PurgeAll
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$Script:CliBoundParameters = @{}
foreach ($entry in $PSBoundParameters.GetEnumerator()) {
    $Script:CliBoundParameters[$entry.Key] = $entry.Value
}

$Script:Defaults = @{
    TunnelName          = 'EXAMPLE_TUNNEL'
    ClientAddress       = '10.0.0.100/32'
    ServerPublicKey     = 'SERVER_PUBLIC_KEY'
    PresharedKey        = ''
    ServerEndpoint      = 'vpn.example.com:51820'
    AllowedIPs          = '0.0.0.0/0, ::/0'
    DNS                 = '1.1.1.1, 1.0.0.1'
    PersistentKeepalive = 25
    ServerExportPath    = Join-Path $PSScriptRoot 'exports'
}

$Script:Paths = @{
    Root             = Join-Path $env:ProgramData 'WinWireGuardSetup'
    Configs          = Join-Path (Join-Path $env:ProgramData 'WinWireGuardSetup') 'Configurations'
    Exports          = Join-Path (Join-Path $env:ProgramData 'WinWireGuardSetup') 'Exports'
    Cache            = Join-Path (Join-Path $env:ProgramData 'WinWireGuardSetup') 'Cache'
    WireGuardExe     = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
    WgExe            = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
    MsiListingUrl    = 'https://download.wireguard.com/windows-client/'
    InstallerPageUrl = 'https://www.wireguard.com/install/'
}

function Write-Info {
    param([string]$Message)
    Write-Host $Message -ForegroundColor Cyan
}

function Write-Success {
    param([string]$Message)
    Write-Host $Message -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host $Message -ForegroundColor Yellow
}

function Test-ParameterBound {
    param([Parameter(Mandatory)][string]$Name)
    $Script:CliBoundParameters.ContainsKey($Name)
}

function Invoke-WithRetry {
    param(
        [Parameter(Mandatory)][scriptblock]$ScriptBlock,
        [int]$MaxAttempts = 3,
        [int]$DelaySeconds = 3,
        [string]$Description = 'operation'
    )

    $attempt = 1
    while ($attempt -le $MaxAttempts) {
        try {
            return & $ScriptBlock
        } catch {
            if ($attempt -ge $MaxAttempts) {
                throw "Failed $Description after $attempt attempts. $($_.Exception.Message)"
            }

            Write-Warn "Retrying $Description after attempt $attempt failed. $($_.Exception.Message)"
            Start-Sleep -Seconds $DelaySeconds
            $attempt++
        }
    }
}

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script from an elevated PowerShell session.'
    }
}

function Ensure-BaseDirectories {
    foreach ($path in @($Script:Paths.Root, $Script:Paths.Configs, $Script:Paths.Exports, $Script:Paths.Cache)) {
        if (-not (Test-Path -LiteralPath $path)) {
            New-Item -Path $path -ItemType Directory -Force | Out-Null
        }
    }
}

function Protect-PathAcl {
    param([Parameter(Mandatory)][string]$Path)

    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $inheritance = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $propagation = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow

    foreach ($identity in @('SYSTEM', 'Administrators')) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($identity, 'FullControl', $inheritance, $propagation, $allow)
        $acl.AddAccessRule($rule) | Out-Null
    }

    $acl.SetAccessRuleProtection($true, $false)
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Protect-FileAcl {
    param([Parameter(Mandatory)][string]$Path)

    $acl = New-Object System.Security.AccessControl.FileSecurity
    $allow = [System.Security.AccessControl.AccessControlType]::Allow

    foreach ($identity in @('SYSTEM', 'Administrators')) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($identity, 'FullControl', $allow)
        $acl.AddAccessRule($rule) | Out-Null
    }

    $acl.SetAccessRuleProtection($true, $false)
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Get-ArchitectureName {
    if ([Environment]::Is64BitOperatingSystem) {
        if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq [System.Runtime.InteropServices.Architecture]::Arm64) {
            return 'arm64'
        }

        return 'amd64'
    }

    return 'x86'
}

function Invoke-DownloadFile {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][string]$DestinationPath
    )

    Write-Info "Downloading $Uri"
    Invoke-WithRetry -Description "download from $Uri" -ScriptBlock {
        Invoke-WebRequest -Uri $Uri -OutFile $DestinationPath -UseBasicParsing
    } | Out-Null
}

function Get-WireGuardInstallerInfo {
    param([string]$RequestedVersion)

    $arch = Get-ArchitectureName
    $page = Invoke-WithRetry -Description 'WireGuard MSI metadata lookup' -ScriptBlock {
        Invoke-WebRequest -Uri $Script:Paths.MsiListingUrl -UseBasicParsing
    }
    $matches = [regex]::Matches($page.Content, "wireguard-$arch-(?<version>\d+\.\d+\.\d+)\.msi")

    if ($matches.Count -eq 0) {
        throw "Unable to discover the latest WireGuard MSI from $($Script:Paths.MsiListingUrl)."
    }

    $versions = $matches |
        ForEach-Object { $_.Groups['version'].Value } |
        Sort-Object -Unique { [version]$_ }

    $selectedVersion = if ($RequestedVersion) {
        if ($versions -notcontains $RequestedVersion) {
            throw "Requested WireGuard version $RequestedVersion was not found for architecture $arch."
        }

        $RequestedVersion
    } else {
        $versions[-1]
    }

    @{
        Version = $selectedVersion
        Arch    = $arch
        Url     = "$($Script:Paths.MsiListingUrl)wireguard-$arch-$selectedVersion.msi"
    }
}

function Get-WireGuardInstalledVersion {
    if (-not (Test-Path -LiteralPath $Script:Paths.WireGuardExe)) {
        return $null
    }

    (Get-Item -LiteralPath $Script:Paths.WireGuardExe).VersionInfo.ProductVersion
}

function Install-WireGuard {
    param(
        [string]$RequestedVersion,
        [string]$CustomDownloadUrl,
        [switch]$ForceReinstall
    )

    Assert-Administrator
    Ensure-BaseDirectories
    foreach ($path in @($Script:Paths.Root, $Script:Paths.Configs, $Script:Paths.Exports, $Script:Paths.Cache)) {
        Protect-PathAcl -Path $path
    }

    $installedVersion = Get-WireGuardInstalledVersion
    $installerInfo = if ($CustomDownloadUrl) {
        @{
            Version = if ($RequestedVersion) { $RequestedVersion } else { 'custom' }
            Url     = $CustomDownloadUrl
            Arch    = Get-ArchitectureName
        }
    } else {
        Get-WireGuardInstallerInfo -RequestedVersion $RequestedVersion
    }

    if ($installedVersion -and -not $ForceReinstall -and $installerInfo.Version -ne 'custom' -and ([version]$installedVersion -ge [version]$installerInfo.Version)) {
        Write-Success "WireGuard $installedVersion is already installed."
        return $installerInfo
    }

    $msiPath = Join-Path $Script:Paths.Cache "wireguard-$($installerInfo.Arch)-$($installerInfo.Version).msi"
    Invoke-DownloadFile -Uri $installerInfo.Url -DestinationPath $msiPath

    Write-Info "Installing WireGuard $($installerInfo.Version)"
    $process = Start-Process -FilePath 'msiexec.exe' -ArgumentList "/i `"$msiPath`" DO_NOT_LAUNCH=1 /qn /norestart" -Wait -PassThru
    if ($process.ExitCode -ne 0) {
        throw "WireGuard MSI install failed with exit code $($process.ExitCode)."
    }

    if (-not (Test-Path -LiteralPath $Script:Paths.WireGuardExe)) {
        throw 'WireGuard installation completed, but wireguard.exe was not found.'
    }

    $newVersion = Get-WireGuardInstalledVersion
    Write-Success "WireGuard installed. Version: $newVersion"
    $installerInfo
}

function Ensure-WireGuardInstalled {
    param([string]$RequestedVersion, [string]$CustomDownloadUrl)

    if (-not (Test-Path -LiteralPath $Script:Paths.WireGuardExe) -or -not (Test-Path -LiteralPath $Script:Paths.WgExe)) {
        Install-WireGuard -RequestedVersion $RequestedVersion -CustomDownloadUrl $CustomDownloadUrl | Out-Null
    }
}

function Invoke-Wg {
    param(
        [Parameter(Mandatory)][string[]]$Arguments,
        [string]$InputText
    )

    Ensure-WireGuardInstalled

    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $Script:Paths.WgExe
    foreach ($argument in $Arguments) {
        $psi.ArgumentList.Add($argument)
    }
    $psi.RedirectStandardInput = $null -ne $InputText
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true

    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $psi
    $null = $process.Start()

    if ($null -ne $InputText) {
        $process.StandardInput.WriteLine($InputText)
        $process.StandardInput.Close()
    }

    $stdout = $process.StandardOutput.ReadToEnd()
    $stderr = $process.StandardError.ReadToEnd()
    $process.WaitForExit()

    if ($process.ExitCode -ne 0) {
        throw "wg.exe failed with exit code $($process.ExitCode): $stderr"
    }

    $stdout.Trim()
}

function New-WireGuardPrivateKey {
    Invoke-Wg -Arguments @('genkey')
}

function Get-WireGuardPublicKey {
    param([Parameter(Mandatory)][string]$PrivateKey)
    Invoke-Wg -Arguments @('pubkey') -InputText $PrivateKey
}

function New-WireGuardPresharedKey {
    Invoke-Wg -Arguments @('genpsk')
}

function Get-TunnelConfigPath {
    param([Parameter(Mandatory)][string]$Name)
    Join-Path $Script:Paths.Configs "$Name.conf"
}

function Get-ServiceNameForTunnel {
    param([Parameter(Mandatory)][string]$Name)
    "WireGuardTunnel`$$Name"
}

function Test-ValidTunnelName {
    param([Parameter(Mandatory)][string]$Name)

    if ($Name -notmatch '^[a-zA-Z0-9_.-]+$') {
        throw 'TunnelName can contain only letters, digits, dot, underscore, and hyphen.'
    }
}

function Build-TunnelConfigText {
    param([Parameter(Mandatory)][hashtable]$Settings)

    $lines = @(
        '[Interface]'
        "PrivateKey = $($Settings.ClientPrivateKey)"
        "Address = $($Settings.ClientAddress)"
    )

    if ($Settings.DNS) {
        $lines += "DNS = $($Settings.DNS)"
    }

    $lines += @(
        ''
        '[Peer]'
        "PublicKey = $($Settings.ServerPublicKey)"
    )

    if ($Settings.PresharedKey) {
        $lines += "PresharedKey = $($Settings.PresharedKey)"
    }

    $lines += @(
        "Endpoint = $($Settings.ServerEndpoint)"
        "AllowedIPs = $($Settings.AllowedIPs)"
    )

    if ($Settings.PersistentKeepalive -gt 0) {
        $lines += "PersistentKeepalive = $($Settings.PersistentKeepalive)"
    }

    $lines -join [Environment]::NewLine
}

function Build-ServerPeerSnippet {
    param(
        [Parameter(Mandatory)][hashtable]$Settings,
        [Parameter(Mandatory)][string]$ClientPublicKey
    )

    $lines = @(
        '# Import this on the server peer side'
        '[Peer]'
        "# Name = $($Settings.TunnelName)"
        "PublicKey = $ClientPublicKey"
    )

    if ($Settings.PresharedKey) {
        $lines += "PresharedKey = $($Settings.PresharedKey)"
    }

    $lines += "AllowedIPs = $($Settings.ClientAddress)"
    $lines -join [Environment]::NewLine
}

function Get-ConfigFieldValue {
    param(
        [Parameter(Mandatory)][string]$ConfigText,
        [Parameter(Mandatory)][string]$FieldName
    )

    $match = [regex]::Match($ConfigText, "(?im)^\s*$FieldName\s*=\s*(.+?)\s*$")
    if ($match.Success) {
        return $match.Groups[1].Value.Trim()
    }

    $null
}

function Save-TunnelConfig {
    param(
        [Parameter(Mandatory)][hashtable]$Settings,
        [Parameter(Mandatory)][string]$ConfigText
    )

    Ensure-BaseDirectories
    Protect-PathAcl -Path $Script:Paths.Root
    Protect-PathAcl -Path $Script:Paths.Configs

    $configPath = Get-TunnelConfigPath -Name $Settings.TunnelName
    Set-Content -LiteralPath $configPath -Value $ConfigText -Encoding ascii -NoNewline
    Protect-FileAcl -Path $configPath
    $configPath
}

function Get-TunnelService {
    param([Parameter(Mandatory)][string]$Name)
    $serviceName = Get-ServiceNameForTunnel -Name $Name
    Get-Service -Name $serviceName -ErrorAction SilentlyContinue
}

function Set-ServiceFailureActions {
    param([Parameter(Mandatory)][string]$ServiceName)

    & sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Null
    & sc.exe failureflag $ServiceName 1 | Out-Null
}

function Install-TunnelService {
    param(
        [Parameter(Mandatory)][string]$TunnelName,
        [Parameter(Mandatory)][string]$ConfigPath
    )

    Assert-Administrator
    Ensure-WireGuardInstalled

    $existing = Get-TunnelService -Name $TunnelName
    if ($existing) {
        Write-Info "Removing existing service for tunnel $TunnelName"
        & $Script:Paths.WireGuardExe /uninstalltunnelservice $TunnelName | Out-Null
        Start-Sleep -Seconds 2
    }

    Write-Info "Installing service for tunnel $TunnelName"
    & $Script:Paths.WireGuardExe /installtunnelservice $ConfigPath | Out-Null
    Start-Sleep -Seconds 2

    $serviceName = Get-ServiceNameForTunnel -Name $TunnelName
    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if (-not $service) {
        throw "Tunnel service $serviceName was not created."
    }

    Set-Service -Name $serviceName -StartupType Automatic
    Set-ServiceFailureActions -ServiceName $serviceName
    Start-Service -Name $serviceName -ErrorAction SilentlyContinue
    Write-Success "Service $serviceName is configured for automatic recovery."
}

function Remove-TunnelService {
    param([Parameter(Mandatory)][string]$TunnelName)

    $service = Get-TunnelService -Name $TunnelName
    if (-not $service) {
        Write-Warn "Tunnel service for $TunnelName does not exist."
        return
    }

    Assert-Administrator
    & $Script:Paths.WireGuardExe /uninstalltunnelservice $TunnelName | Out-Null
    Start-Sleep -Seconds 2
    Write-Success "Removed service for tunnel $TunnelName."
}

function Get-ManagedTunnelNames {
    if (-not (Test-Path -LiteralPath $Script:Paths.Configs)) {
        return @()
    }

    Get-ChildItem -LiteralPath $Script:Paths.Configs -Filter '*.conf' -File -ErrorAction SilentlyContinue |
        Sort-Object Name |
        ForEach-Object { $_.BaseName }
}

function Get-TunnelInventory {
    $configNames = Get-ManagedTunnelNames
    $serviceNames = Get-Service -Name 'WireGuardTunnel$*' -ErrorAction SilentlyContinue |
        Sort-Object Name |
        ForEach-Object { $_.Name.Substring('WireGuardTunnel$'.Length) }

    ($configNames + $serviceNames) | Sort-Object -Unique | ForEach-Object {
        $name = $_
        $configPath = Get-TunnelConfigPath -Name $name
        $service = Get-TunnelService -Name $name

        [pscustomobject]@{
            TunnelName   = $name
            ConfigExists = Test-Path -LiteralPath $configPath
            ConfigPath   = if (Test-Path -LiteralPath $configPath) { $configPath } else { $null }
            ServiceName  = if ($service) { $service.Name } else { $null }
            ServiceState = if ($service) { $service.Status } else { $null }
        }
    }
}

function Show-TunnelInventory {
    param([switch]$ServicesOnly)

    $items = Get-TunnelInventory
    if (-not $items) {
        Write-Warn 'No managed tunnels or WireGuard tunnel services found.'
        return
    }

    if ($ServicesOnly) {
        $items |
            Select-Object TunnelName, ServiceName, ServiceState |
            Format-Table -AutoSize
        return
    }

    $items |
        Select-Object TunnelName, ConfigExists, ServiceName, ServiceState, ConfigPath |
        Format-Table -AutoSize
}

function Read-ConfigValue {
    param(
        [string]$Prompt,
        [string]$DefaultValue,
        [switch]$Required,
        [switch]$AllowEmpty
    )

    while ($true) {
        $suffix = if ($DefaultValue) { " [$DefaultValue]" } else { '' }
        $value = Read-Host "$Prompt$suffix"

        if ([string]::IsNullOrWhiteSpace($value)) {
            if ($AllowEmpty) {
                return ''
            }

            if ($DefaultValue) {
                return $DefaultValue
            }

            if (-not $Required) {
                return $null
            }

            Write-Warn 'A value is required.'
            continue
        }

        return $value.Trim()
    }
}

function Read-YesNo {
    param(
        [Parameter(Mandatory)][string]$Prompt,
        [bool]$Default = $true
    )

    while ($true) {
        $hint = if ($Default) { '[Y/n]' } else { '[y/N]' }
        $inputValue = Read-Host "$Prompt $hint"

        if ([string]::IsNullOrWhiteSpace($inputValue)) {
            return $Default
        }

        switch -Regex ($inputValue.Trim()) {
            '^(y|yes)$' { return $true }
            '^(n|no)$' { return $false }
            default { Write-Warn 'Enter y or n.' }
        }
    }
}

function Resolve-TunnelSettings {
    param([switch]$InteractiveMode)

    $settings = @{
        TunnelName          = if ($TunnelName) { $TunnelName } else { $Script:Defaults.TunnelName }
        ClientPrivateKey    = $ClientPrivateKey
        ClientAddress       = if ($ClientAddress) { $ClientAddress } else { $Script:Defaults.ClientAddress }
        ServerPublicKey     = if ($ServerPublicKey) { $ServerPublicKey } else { $Script:Defaults.ServerPublicKey }
        PresharedKey        = if ($PresharedKey) { $PresharedKey } else { $Script:Defaults.PresharedKey }
        ServerEndpoint      = if ($ServerEndpoint) { $ServerEndpoint } else { $Script:Defaults.ServerEndpoint }
        AllowedIPs          = if ($AllowedIPs) { $AllowedIPs } else { $Script:Defaults.AllowedIPs }
        DNS                 = if (Test-ParameterBound -Name 'DNS') { $DNS } else { $Script:Defaults.DNS }
        PersistentKeepalive = $PersistentKeepalive
    }

    if ($InteractiveMode) {
        Write-Host ''
        Write-Host 'Interactive WireGuard Tunnel Setup' -ForegroundColor Cyan
        $settings.TunnelName = Read-ConfigValue -Prompt 'Tunnel name' -DefaultValue $settings.TunnelName -Required
        $settings.ClientAddress = Read-ConfigValue -Prompt 'Client address/CIDR' -DefaultValue $settings.ClientAddress -Required
        $settings.ServerPublicKey = Read-ConfigValue -Prompt 'Server public key' -DefaultValue $settings.ServerPublicKey -Required
        $settings.ServerEndpoint = Read-ConfigValue -Prompt 'Server endpoint host:port' -DefaultValue $settings.ServerEndpoint -Required
        $settings.AllowedIPs = Read-ConfigValue -Prompt 'Allowed IPs (comma separated)' -DefaultValue $settings.AllowedIPs -Required
        $settings.DNS = Read-ConfigValue -Prompt 'DNS servers (comma separated, blank to omit)' -DefaultValue $settings.DNS -AllowEmpty
        $settings.PersistentKeepalive = [int](Read-ConfigValue -Prompt 'PersistentKeepalive seconds (0 to disable)' -DefaultValue ([string]$settings.PersistentKeepalive) -Required)

        $shouldGeneratePrivateKey = if ($ClientPrivateKey) { $false } else { Read-YesNo -Prompt 'Generate a new client private key?' -Default $true }
        if ($shouldGeneratePrivateKey -or $GeneratePrivateKey) {
            Ensure-WireGuardInstalled -RequestedVersion $WireGuardVersion -CustomDownloadUrl $WireGuardDownloadUrl
            $settings.ClientPrivateKey = New-WireGuardPrivateKey
        } else {
            $settings.ClientPrivateKey = Read-ConfigValue -Prompt 'Client private key' -DefaultValue $settings.ClientPrivateKey -Required
        }

        $wantPsk = if ($PresharedKey) { $true } else { Read-YesNo -Prompt 'Use a preshared key?' -Default $false }
        if ($wantPsk) {
            $generatePsk = if ($PresharedKey) { $false } else { Read-YesNo -Prompt 'Generate the preshared key?' -Default $true }
            if ($generatePsk -or $GeneratePresharedKey) {
                Ensure-WireGuardInstalled -RequestedVersion $WireGuardVersion -CustomDownloadUrl $WireGuardDownloadUrl
                $settings.PresharedKey = New-WireGuardPresharedKey
            } else {
                $settings.PresharedKey = Read-ConfigValue -Prompt 'Preshared key' -DefaultValue $settings.PresharedKey -Required
            }
        } else {
            $settings.PresharedKey = ''
        }
    } else {
        if (-not $settings.TunnelName) {
            throw 'TunnelName is required.'
        }

        if (-not $settings.ClientPrivateKey -or $GeneratePrivateKey) {
            Ensure-WireGuardInstalled -RequestedVersion $WireGuardVersion -CustomDownloadUrl $WireGuardDownloadUrl
            $settings.ClientPrivateKey = New-WireGuardPrivateKey
        }

        if ($GeneratePresharedKey -and -not $settings.PresharedKey) {
            Ensure-WireGuardInstalled -RequestedVersion $WireGuardVersion -CustomDownloadUrl $WireGuardDownloadUrl
            $settings.PresharedKey = New-WireGuardPresharedKey
        }

        foreach ($requiredKey in @('ClientAddress', 'ServerPublicKey', 'ServerEndpoint', 'AllowedIPs')) {
            if ([string]::IsNullOrWhiteSpace($settings[$requiredKey])) {
                throw "$requiredKey is required."
            }
        }
    }

    Test-ValidTunnelName -Name $settings.TunnelName
    $settings
}

function Write-ServerSnippetIfRequested {
    param(
        [Parameter(Mandatory)][hashtable]$Settings,
        [Parameter(Mandatory)][string]$ClientPublicKey
    )

    if (-not $ExportServerConfig) {
        return $null
    }

    Ensure-BaseDirectories
    Protect-PathAcl -Path $Script:Paths.Exports

    $exportDirectory = if ($ServerExportPath) { $ServerExportPath } else { $Script:Paths.Exports }
    if (-not (Test-Path -LiteralPath $exportDirectory)) {
        New-Item -Path $exportDirectory -ItemType Directory -Force | Out-Null
    }

    $exportPath = Join-Path $exportDirectory "$($Settings.TunnelName)-server-peer.conf"
    $snippet = Build-ServerPeerSnippet -Settings $Settings -ClientPublicKey $ClientPublicKey
    Set-Content -LiteralPath $exportPath -Value $snippet -Encoding ascii -NoNewline
    Protect-FileAcl -Path $exportPath
    $exportPath
}

function Show-TunnelSummary {
    param(
        [Parameter(Mandatory)][hashtable]$Settings,
        [Parameter(Mandatory)][string]$ConfigPath,
        [Parameter(Mandatory)][string]$ClientPublicKey,
        [string]$ServiceName,
        [string]$ServerSnippetPath
    )

    Write-Host ''
    Write-Success 'WireGuard tunnel summary'
    Write-Host "Tunnel name     : $($Settings.TunnelName)"
    Write-Host "Config path     : $ConfigPath"
    Write-Host "Public key      : $ClientPublicKey"
    Write-Host "Client address  : $($Settings.ClientAddress)"
    Write-Host "Endpoint        : $($Settings.ServerEndpoint)"
    Write-Host "Allowed IPs     : $($Settings.AllowedIPs)"
    Write-Host "DNS             : $(if ($Settings.DNS) { $Settings.DNS } else { '(not set)' })"
    Write-Host "Preshared key   : $(if ($Settings.PresharedKey) { 'configured' } else { 'not set' })"
    Write-Host "Service name    : $(if ($ServiceName) { $ServiceName } else { '(not installed)' })"
    Write-Host "Server export   : $(if ($ServerSnippetPath) { $ServerSnippetPath } else { '(not exported)' })"
}

function Setup-Tunnel {
    param([switch]$InteractiveMode)

    Assert-Administrator

    if (-not $SkipWireGuardInstall) {
        Install-WireGuard -RequestedVersion $WireGuardVersion -CustomDownloadUrl $WireGuardDownloadUrl | Out-Null
    } else {
        Ensure-WireGuardInstalled -RequestedVersion $WireGuardVersion -CustomDownloadUrl $WireGuardDownloadUrl
    }

    $settings = Resolve-TunnelSettings -InteractiveMode:$InteractiveMode
    $configText = Build-TunnelConfigText -Settings $settings
    $configPath = Save-TunnelConfig -Settings $settings -ConfigText $configText
    $clientPublicKey = Get-WireGuardPublicKey -PrivateKey $settings.ClientPrivateKey

    if ($InteractiveMode -and -not $ExportServerConfig) {
        if (Read-YesNo -Prompt 'Export a server-side peer snippet for easy import?' -Default $true) {
            $script:ExportServerConfig = $true
        }
    }

    $serverSnippetPath = Write-ServerSnippetIfRequested -Settings $settings -ClientPublicKey $clientPublicKey

    $serviceName = $null
    if (-not $SkipServiceInstall) {
        Install-TunnelService -TunnelName $settings.TunnelName -ConfigPath $configPath
        $serviceName = Get-ServiceNameForTunnel -Name $settings.TunnelName
    }

    Show-TunnelSummary -Settings $settings -ConfigPath $configPath -ClientPublicKey $clientPublicKey -ServiceName $serviceName -ServerSnippetPath $serverSnippetPath
}

function Import-Tunnel {
    param([switch]$InteractiveMode)

    Assert-Administrator
    Ensure-BaseDirectories

    $importSource = $null
    if ($ConfigPath) {
        $importSource = Get-Content -LiteralPath $ConfigPath -Raw
        if (-not $TunnelName) {
            $TunnelName = [IO.Path]::GetFileNameWithoutExtension($ConfigPath)
        }
    } elseif ($ImportConfigText) {
        $importSource = $ImportConfigText
    } elseif ($InteractiveMode) {
        $selectedPath = Read-ConfigValue -Prompt 'Path to .conf file to import' -Required
        $importSource = Get-Content -LiteralPath $selectedPath -Raw
        if (-not $TunnelName) {
            $TunnelName = [IO.Path]::GetFileNameWithoutExtension($selectedPath)
        }
    } else {
        throw 'Provide ConfigPath or ImportConfigText.'
    }

    $name = if ($TunnelName) { $TunnelName } else { Read-ConfigValue -Prompt 'Tunnel name' -DefaultValue $Script:Defaults.TunnelName -Required }
    Test-ValidTunnelName -Name $name

    Ensure-WireGuardInstalled -RequestedVersion $WireGuardVersion -CustomDownloadUrl $WireGuardDownloadUrl
    $savedPath = Save-TunnelConfig -Settings @{ TunnelName = $name } -ConfigText $importSource.TrimEnd()

    $shouldConfigureService = $ConfigureExistingService
    if ($InteractiveMode -or -not (Test-ParameterBound -Name 'ConfigureExistingService')) {
        $shouldConfigureService = Read-YesNo -Prompt 'Install or refresh the always-on service for this tunnel?' -Default $true
    }

    if ($shouldConfigureService) {
        Install-TunnelService -TunnelName $name -ConfigPath $savedPath
    }

    Write-Success "Imported tunnel $name to $savedPath"

    $privateKey = Get-ConfigFieldValue -ConfigText $importSource -FieldName 'PrivateKey'
    if ($privateKey) {
        $publicKey = Get-WireGuardPublicKey -PrivateKey $privateKey
        Write-Host "Public key      : $publicKey"
    }
}

function Edit-Tunnel {
    Assert-Administrator
    Ensure-BaseDirectories

    if (-not $TunnelName) {
        Show-TunnelInventory
        $TunnelName = Read-ConfigValue -Prompt 'Tunnel name to edit' -Required
    }

    $configPath = Get-TunnelConfigPath -Name $TunnelName
    if (-not (Test-Path -LiteralPath $configPath)) {
        throw "Managed config $configPath does not exist."
    }

    if ($OpenEditor -or -not (Test-ParameterBound -Name 'OpenEditor')) {
        Start-Process -FilePath 'notepad.exe' -ArgumentList "`"$configPath`"" -Wait
    }

    Protect-FileAcl -Path $configPath

    $shouldConfigureService = $ConfigureExistingService
    if (-not (Test-ParameterBound -Name 'ConfigureExistingService')) {
        $shouldConfigureService = $true
    }

    if ($shouldConfigureService) {
        Install-TunnelService -TunnelName $TunnelName -ConfigPath $configPath
    }

    Write-Success "Edited and refreshed tunnel $TunnelName."
}

function Configure-TunnelService {
    Assert-Administrator

    if (-not $TunnelName) {
        Show-TunnelInventory
        $TunnelName = Read-ConfigValue -Prompt 'Tunnel name to configure as always-on' -Required
    }

    $configPath = Get-TunnelConfigPath -Name $TunnelName
    if (-not (Test-Path -LiteralPath $configPath)) {
        throw "Managed config $configPath does not exist."
    }

    Ensure-WireGuardInstalled -RequestedVersion $WireGuardVersion -CustomDownloadUrl $WireGuardDownloadUrl
    Install-TunnelService -TunnelName $TunnelName -ConfigPath $configPath
}

function Delete-Tunnel {
    param([switch]$InteractiveMode)

    Assert-Administrator

    if (-not $TunnelName) {
        Show-TunnelInventory
        $TunnelName = Read-ConfigValue -Prompt 'Tunnel name to delete' -Required
    }

    $configPath = Get-TunnelConfigPath -Name $TunnelName
    $serviceExists = [bool](Get-TunnelService -Name $TunnelName)
    $configExists = Test-Path -LiteralPath $configPath
    $deleteService = $RemoveService
    $deleteConfig = $RemoveConfig

    if ($InteractiveMode -or (-not $RemoveService -and -not $RemoveConfig)) {
        if ($serviceExists -and -not $RemoveService) {
            $deleteService = Read-YesNo -Prompt 'Delete the tunnel service?' -Default $true
        }

        if ($configExists -and -not $RemoveConfig) {
            $deleteConfig = Read-YesNo -Prompt 'Delete the managed config file?' -Default $true
        }
    }

    if ($deleteService -and $serviceExists) {
        Remove-TunnelService -TunnelName $TunnelName
    }

    if ($deleteConfig -and $configExists) {
        Remove-Item -LiteralPath $configPath -Force
        Write-Success "Deleted config $configPath"
    }
}

function Get-WireGuardUninstallRecord {
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )

    foreach ($path in $paths) {
        $record = Get-ItemProperty -Path $path -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -eq 'WireGuard' } |
            Select-Object -First 1

        if ($record) {
            return $record
        }
    }
}

function Remove-WireGuardInstallation {
    $record = Get-WireGuardUninstallRecord
    if (-not $record) {
        if (-not (Test-Path -LiteralPath $Script:Paths.WireGuardExe)) {
            Write-Warn 'WireGuard is not installed.'
            return
        }

        Write-Warn 'WireGuard uninstall entry was not found.'
        return
    }

    Assert-Administrator
    Write-Info 'Uninstalling WireGuard'
    $uninstallString = [string]$record.UninstallString
    if ($uninstallString -match 'MsiExec\.exe') {
        $guid = [regex]::Match($uninstallString, '\{[A-F0-9-]+\}', 'IgnoreCase').Value
        if (-not $guid) {
            throw 'WireGuard uninstall command did not include an MSI product code.'
        }

        $process = Start-Process -FilePath 'msiexec.exe' -ArgumentList "/x $guid /qn /norestart" -Wait -PassThru
        if ($process.ExitCode -ne 0) {
            throw "WireGuard uninstall failed with exit code $($process.ExitCode)."
        }
    } else {
        throw "Unsupported WireGuard uninstall command: $uninstallString"
    }

    Write-Success 'WireGuard uninstall completed.'
}

function Remove-ManagedPaths {
    if (Test-Path -LiteralPath $Script:Paths.Root) {
        Remove-Item -LiteralPath $Script:Paths.Root -Recurse -Force
        Write-Success "Removed $($Script:Paths.Root)"
    }
}

function Remove-Selection {
    param([switch]$InteractiveMode)

    Assert-Administrator

    if ($InteractiveMode -and -not ($RemoveService -or $RemoveConfig -or $RemoveWireGuard -or $PurgeAll)) {
        $script:RemoveService = Read-YesNo -Prompt 'Remove one or more tunnel services?' -Default $true
        $script:RemoveConfig = Read-YesNo -Prompt 'Remove one or more managed config files?' -Default $true
        $script:RemoveWireGuard = Read-YesNo -Prompt 'Uninstall WireGuard itself?' -Default $false
        $script:PurgeAll = Read-YesNo -Prompt 'Purge all managed files under ProgramData?' -Default $false
    }

    if ($PurgeAll) {
        foreach ($item in Get-TunnelInventory) {
            if ($item.ServiceName) {
                Remove-TunnelService -TunnelName $item.TunnelName
            }
        }

        if ($RemoveWireGuard) {
            Remove-WireGuardInstallation
        }

        Remove-ManagedPaths
        return
    }

    if ($RemoveService) {
        if ($TunnelName) {
            Remove-TunnelService -TunnelName $TunnelName
        } else {
            foreach ($item in Get-TunnelInventory | Where-Object { $_.ServiceName }) {
                Remove-TunnelService -TunnelName $item.TunnelName
            }
        }
    }

    if ($RemoveConfig) {
        $targets = if ($TunnelName) {
            @(Get-TunnelConfigPath -Name $TunnelName)
        } else {
            Get-ChildItem -LiteralPath $Script:Paths.Configs -Filter '*.conf' -File -ErrorAction SilentlyContinue | ForEach-Object FullName
        }

        foreach ($target in $targets) {
            if (Test-Path -LiteralPath $target) {
                Remove-Item -LiteralPath $target -Force
                Write-Success "Removed $target"
            }
        }
    }

    if ($RemoveWireGuard) {
        Remove-WireGuardInstallation
    }
}

function Show-InteractiveMenu {
    Write-Host ''
    Write-Host 'WireGuard Windows Setup' -ForegroundColor Cyan
    Write-Host '1. Install or update WireGuard'
    Write-Host '2. Create or update a tunnel'
    Write-Host '3. Import a tunnel from config'
    Write-Host '4. List tunnels and services'
    Write-Host '5. Edit an existing managed tunnel'
    Write-Host '6. Configure an existing tunnel service'
    Write-Host '7. Delete a tunnel or config'
    Write-Host '8. Remove components'
    Write-Host '9. Purge everything'
    Write-Host '0. Exit'
}

function Invoke-InteractiveWorkflow {
    while ($true) {
        Show-InteractiveMenu
        $choice = Read-Host 'Select an option'

        switch ($choice) {
            '1' { Install-WireGuard -RequestedVersion $WireGuardVersion -CustomDownloadUrl $WireGuardDownloadUrl -ForceReinstall }
            '2' { Setup-Tunnel -InteractiveMode }
            '3' { Import-Tunnel -InteractiveMode }
            '4' { Show-TunnelInventory -ServicesOnly:$ListServicesOnly }
            '5' { Edit-Tunnel }
            '6' { Configure-TunnelService }
            '7' { Delete-Tunnel -InteractiveMode }
            '8' { Remove-Selection -InteractiveMode }
            '9' {
                $script:PurgeAll = $true
                $script:RemoveWireGuard = $true
                Remove-Selection
            }
            '0' { return }
            default { Write-Warn 'Select a valid menu option.' }
        }

        Write-Host ''
    }
}

switch ($Action) {
    'Interactive'       { Invoke-InteractiveWorkflow }
    'InstallWireGuard'  { Install-WireGuard -RequestedVersion $WireGuardVersion -CustomDownloadUrl $WireGuardDownloadUrl }
    'UpdateWireGuard'   { Install-WireGuard -RequestedVersion $WireGuardVersion -CustomDownloadUrl $WireGuardDownloadUrl -ForceReinstall }
    'SetupTunnel'       { Setup-Tunnel }
    'AddTunnel'         { Setup-Tunnel }
    'ImportTunnel'      { Import-Tunnel }
    'ListTunnels'       { Show-TunnelInventory -ServicesOnly:$ListServicesOnly }
    'EditTunnel'        { Edit-Tunnel }
    'ConfigureService'  { Configure-TunnelService }
    'DeleteTunnel'      { Delete-Tunnel }
    'Remove'            { Remove-Selection }
    'Purge' {
        $script:PurgeAll = $true
        $script:RemoveWireGuard = $true
        Remove-Selection
    }
}
