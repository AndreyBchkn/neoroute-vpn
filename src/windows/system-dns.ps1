# NeoRoute opt-in IPv4 DNS client configuration. No routes, VPN adapters, IPv6,
# DNS cache, policies or global DoH mappings are changed by this helper.
# Call elevated from Windows PowerShell with a private, persistent app-data path:
#   -Action Apply -JournalPath <path> -InterfaceIndex <context.directIfIndex>
#       -ExpectedNextHop <context.directNextHop>
#   -Action Restore -JournalPath <same path>
# Manual application can use an explicit index or exact -InterfaceAlias without
# specifying a gateway. No default-route selection is performed here.
# Exit 0: the requested configuration was verified, or no change was owned.
# Exit 1: see stderr. Keep the journal and retry Restore when the issue is resolved.
# Configuration verification is not a DNS traffic probe (IPv6, NRPT, other
# interfaces and individual applications may resolve names independently).
[CmdletBinding(PositionalBinding = $false)]
param(
    [ValidateSet('Apply', 'Restore', 'NrptApply', 'NrptRestore')][string]$Action,
    [string]$JournalPath,
    [uint32]$InterfaceIndex,
    [string]$InterfaceAlias,
    [string]$ExpectedNextHop,
    [string[]]$Servers,
    [string]$DomainList
)

# Адреса, которые ставит NeoRoute. По умолчанию Cloudflare (режим DoH),
# но для локального split-DNS передаётся 127.0.0.1 через -Servers.
$script:RequestedServers = $Servers

function Initialize-DnsNative {
    if ('NeoRouteSystemDns.Native' -as [type]) { return }
    # The IP Helper API lets us set an ordered list in ONE IPv4-only call without
    # reapplying unrelated fields. An empty string clears the static override.
    # https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-setinterfacednssettings
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace NeoRouteSystemDns
{
    public static class Native
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct Settings1
        {
            public uint Version;
            public ulong Flags;
            public IntPtr Domain, NameServer, SearchList;
            public uint RegistrationEnabled, RegisterAdapterName, EnableLLMNR, QueryAdapterName;
            public IntPtr ProfileNameServer;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Settings3
        {
            public Settings1 Base;
            public uint DisableUnconstrainedQueries;
            public IntPtr SupplementalSearchList;
            public uint ServerPropertyCount;
            public IntPtr ServerProperties;
            public uint ProfileServerPropertyCount;
            public IntPtr ProfileServerProperties;
        }

        public sealed class Snapshot
        {
            public string StaticServers, ProfileServers;
            public bool HasCustomEncryption;
        }

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint GetInterfaceDnsSettings(Guid adapter, ref Settings3 settings);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern void FreeInterfaceDnsSettings(ref Settings3 settings);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint SetInterfaceDnsSettings(Guid adapter, ref Settings1 settings);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint ConvertInterfaceIndexToLuid(uint index, out ulong luid);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint ConvertInterfaceLuidToGuid(ref ulong luid, out Guid adapter);

        [DllImport("kernel32.dll", EntryPoint = "MoveFileExW", ExactSpelling = true,
            CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool MoveFileEx(string from, string to, uint flags);

        private static void Check(uint status, string operation)
        {
            if (status != 0)
                throw new Win32Exception((int)status, operation + " failed (Windows error " +
                    status + "): " + new Win32Exception((int)status).Message);
        }

        public static Snapshot Read(Guid adapter)
        {
            Settings3 settings = new Settings3();
            // Caller sets only Version. The default stack is IPv4, not IPv6.
            settings.Base.Version = 3;
            Check(GetInterfaceDnsSettings(adapter, ref settings), "Read adapter IPv4 DNS settings");
            try
            {
                if ((settings.Base.Flags & 0x0001UL) != 0)
                    throw new InvalidOperationException("Windows returned IPv6 settings for an IPv4 request.");
                return new Snapshot {
                    StaticServers = Marshal.PtrToStringUni(settings.Base.NameServer),
                    ProfileServers = Marshal.PtrToStringUni(settings.Base.ProfileNameServer),
                    HasCustomEncryption = settings.ServerPropertyCount != 0 ||
                        settings.ProfileServerPropertyCount != 0
                };
            }
            finally { FreeInterfaceDnsSettings(ref settings); }
        }

        public static void SetIPv4(uint verifiedIndex, Guid adapter, string servers)
        {
            // Pin the native setter to the GUID. A recycled interface index must
            // never result in sending a DNS change to its replacement adapter.
            ulong luid;
            Guid current;
            Check(ConvertInterfaceIndexToLuid(verifiedIndex, out luid), "Resolve verified interface index");
            Check(ConvertInterfaceLuidToGuid(ref luid, out current), "Resolve verified adapter GUID");
            if (current != adapter)
                throw new InvalidOperationException("The verified interface index changed ownership. No DNS write was attempted.");

            Settings1 settings = new Settings1();
            settings.Version = 1;
            settings.Flags = 0x0002UL; // DNS_SETTING_NAMESERVER, without DNS_SETTING_IPV6
            settings.NameServer = Marshal.StringToHGlobalUni(servers);
            try { Check(SetInterfaceDnsSettings(adapter, ref settings), "Set adapter IPv4 DNS servers"); }
            finally { Marshal.FreeHGlobal(settings.NameServer); }
        }

        public static void CommitNewJournal(string staged, string path)
        {
            // Same-directory rename, without replacement, with write-through.
            if (!MoveFileEx(staged, path, 0x00000008U))
                Check((uint)Marshal.GetLastWin32Error(), "Commit DNS recovery journal");
        }
    }
}
'@
}

function Get-CloudflareServers { '1.1.1.1'; '1.0.0.1' }

function Get-OwnedServers {
    if ($script:RequestedServers -and @($script:RequestedServers).Count -gt 0) {
        return @(@($script:RequestedServers) | ForEach-Object { ConvertTo-ExactIPv4 ([string]$_) })
    }
    return @(Get-CloudflareServers)
}

function ConvertTo-ExactIPv4([object]$Value) {
    $parsed = $null
    if ($Value -isnot [string] -or $Value -cnotmatch '^([0-9]{1,3}\.){3}[0-9]{1,3}$' -or
        -not [Net.IPAddress]::TryParse($Value, [ref]$parsed) -or
        $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
        $parsed.ToString() -cne $Value) {
        throw "Expected a canonical IPv4 address, got '$Value'."
    }
    return $parsed.ToString()
}

function Resolve-DnsAdapter([uint32]$Index, [string]$Alias, [guid]$PinnedGuid = [guid]::Empty) {
    try {
        if ($Index) {
            $adapters = @(Get-NetAdapter -InterfaceIndex $Index -Physical -IncludeHidden -ErrorAction Stop)
        } else {
            # Get-NetAdapter -Name accepts wildcard syntax; escape user input,
            # then additionally verify the exact returned alias.
            $literal = [Management.Automation.WildcardPattern]::Escape($Alias)
            $adapters = @(Get-NetAdapter -Name $literal -Physical -IncludeHidden -ErrorAction Stop)
        }
    } catch { throw "Cannot verify physical network adapter (index $Index, alias '$Alias'): $($_.Exception.Message)" }
    if ($adapters.Count -ne 1 -or -not $adapters[0].HardwareInterface) {
        throw "Expected exactly one physical network adapter (index $Index, alias '$Alias')."
    }
    $adapter = $adapters[0]
    $actualIndex = [uint32]$adapter.InterfaceIndex
    $actualGuid = [guid]$adapter.InterfaceGuid
    if (-not $actualIndex -or ($Index -and $actualIndex -ne $Index) -or
        ($Alias -and $adapter.Name -ine $Alias) -or $actualGuid -eq [guid]::Empty) {
        throw 'Windows did not return the exact physical adapter requested; no DNS write was attempted.'
    }
    if ($PinnedGuid -ne [guid]::Empty -and $actualGuid -ne $PinnedGuid) {
        throw "Adapter identity changed at interface index $Index. Do not restore to that index; reconnect the original adapter and retry Restore."
    }
    [pscustomobject]@{ Index = $actualIndex; Guid = $actualGuid }
}

function Assert-DnsGateway([object]$Target, [string]$NextHop) {
    if (-not $NextHop) { return }
    try {
        $routes = @(Get-NetRoute -InterfaceIndex $Target.Index -AddressFamily IPv4 -PolicyStore ActiveStore `
            -DestinationPrefix '0.0.0.0/0' -NextHop $NextHop -ErrorAction Stop)
    } catch { $routes = @() }
    if ($routes.Count -ne 1 -or $routes[0].InterfaceIndex -ne $Target.Index -or
        $routes[0].DestinationPrefix -cne '0.0.0.0/0' -or $routes[0].NextHop -cne $NextHop) {
        throw "Physical interface $($Target.Index) no longer has the expected IPv4 default route through $NextHop. Reconnect and use fresh VPN context."
    }
}

function Assert-DohAllowedByPolicy {
    # Respect administrative policy without writing any policy or global settings.
    $policy = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Policies\Microsoft\Windows NT\DNSClient')
    if ($null -ne $policy) {
        try {
            if ($policy.GetValue('DoHPolicy', 0) -notin @(0, 2, 3) -or
                $policy.GetValue('DohPolicySetting', 0) -ne 0) {
                throw 'Windows DNS Client policy blocks DoH or could not be verified. Ask your administrator; no policy was changed.'
            }
        } finally { $policy.Dispose() }
    }
}

function Assert-CloudflareDoh {
    if (-not (Get-Command Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue)) {
        throw 'Windows does not expose native DNS-over-HTTPS configuration. Use Windows 11 or leave system DoH disabled; DNS was not changed.'
    }
    Assert-DohAllowedByPolicy
    foreach ($server in Get-CloudflareServers) {
        try { $records = @(Get-DnsClientDohServerAddress -ServerAddress $server -ErrorAction Stop) }
        catch { throw "Cannot read the Windows Cloudflare DoH mapping for ${server}: $($_.Exception.Message)" }
        if ($records.Count -ne 1 -or $records[0].ServerAddress -cne $server -or
            $records[0].DohTemplate -cne 'https://cloudflare-dns.com/dns-query' -or
            $records[0].AutoUpgrade -isnot [bool] -or -not $records[0].AutoUpgrade -or
            $records[0].AllowFallbackToUdp -isnot [bool] -or $records[0].AllowFallbackToUdp) {
            throw "Cloudflare DoH mapping for $server is missing or not usable. Ask your administrator to configure the existing Windows mapping with https://cloudflare-dns.com/dns-query, AutoUpgrade=True, and AllowFallbackToUdp=False, or leave system DoH disabled. No global setting was changed."
        }
    }
}

function Read-AdapterDns([object]$Target) {
    $null = Resolve-DnsAdapter -Index $Target.Index -PinnedGuid $Target.Guid
    Initialize-DnsNative
    try { $snapshot = [NeoRouteSystemDns.Native]::Read($Target.Guid) }
    catch {
        throw "Cannot verify the original IPv4 DNS source and adapter overrides on interface $($Target.Index). Use a supported Windows DoH build. $($_.Exception.Message)"
    }
    if (-not [string]::IsNullOrWhiteSpace($snapshot.ProfileServers) -or $snapshot.HasCustomEncryption) {
        throw "Interface $($Target.Index) has profile-specific IPv4 DNS or per-adapter IPv4 encryption settings. They will not be overwritten."
    }
    $static = @()
    if (-not [string]::IsNullOrWhiteSpace($snapshot.StaticServers)) {
        $static = @($snapshot.StaticServers.Trim() -split '[,\s]+' | ForEach-Object { ConvertTo-ExactIPv4 $_ })
    }
    $rows = @(Get-DnsClientServerAddress -InterfaceIndex $Target.Index -AddressFamily IPv4 -ErrorAction Stop)
    if ($rows.Count -ne 1 -or $rows[0].InterfaceIndex -ne $Target.Index -or [int]$rows[0].AddressFamily -ne 2) {
        throw "Cannot verify effective IPv4 DNS server addresses for interface $($Target.Index)."
    }
    $effective = @($rows[0].ServerAddresses | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        ForEach-Object { ConvertTo-ExactIPv4 $_ })
    if ($static.Count -and (-not (Test-DnsList $static $effective))) {
        throw "Configured and effective static IPv4 DNS differ on interface $($Target.Index). Check the Windows adapter settings/policy and retry."
    }
    $null = Resolve-DnsAdapter -Index $Target.Index -PinnedGuid $Target.Guid
    [pscustomobject]@{ Mode = $(if ($static.Count) { 'Static' } else { 'Automatic' }); Servers = $static; Effective = $effective }
}

function Set-AdapterDns([object]$Target, [string[]]$Servers) {
    Initialize-DnsNative
    [NeoRouteSystemDns.Native]::SetIPv4($Target.Index, $Target.Guid, ($Servers -join ','))
}

function Test-DnsList([string[]]$Left, [string[]]$Right) {
    return (($Left -join ',') -ceq ($Right -join ','))
}

function Test-DnsState([object]$Left, [object]$Right) {
    # Automatic state has no static override; DHCP-provided resolvers can change.
    return ($Left.Mode -ceq $Right.Mode -and (Test-DnsList $Left.Servers $Right.Servers))
}

function Get-OwnedDnsState([object[]]$Servers) {
    if ($null -eq $Servers -or @($Servers).Count -eq 0) { $Servers = Get-OwnedServers }
    [pscustomobject]@{ Mode = 'Static'; Servers = @($Servers) }
}

function Get-JournalAttributes([string]$Path) {
    try { return [IO.File]::GetAttributes($Path) }
    catch [IO.FileNotFoundException] { return $null }
    catch [IO.DirectoryNotFoundException] { return $null }
}

function Resolve-DnsJournalPath([string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:[\\/]' -or $Path.Substring(2).Contains(':')) {
        throw 'JournalPath must be an absolute local application-data file path.'
    }
    $full = [IO.Path]::GetFullPath($Path)
    if (-not [IO.Path]::GetFileName($full) -or $full -match '[. ](?:[\\/]|$)') {
        throw 'JournalPath must name a regular file in a private application-data directory.'
    }
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) { throw 'JournalPath must be on a fixed local drive.' }
    foreach ($volatile in @([IO.Path]::GetTempPath(), "$env:SystemRoot\Temp")) {
        $prefix = [IO.Path]::GetFullPath($volatile).TrimEnd('\', '/') + '\'
        if ($full.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Do not use a temporary directory for the DNS journal. Choose persistent application data.'
        }
    }
    # Require the caller to create the private directory. Do not write through
    # junctions or symlinks, including a reparse point on the file itself.
    $pathPart = $full
    while ($pathPart) {
        $attributes = Get-JournalAttributes $pathPart
        if (($null -eq $attributes -and $pathPart -ne $full) -or
            ($null -ne $attributes -and (($attributes -band [IO.FileAttributes]::ReparsePoint) -or
                (($pathPart -ne $full) -ne [bool]($attributes -band [IO.FileAttributes]::Directory))))) {
            throw "Invalid DNS journal path component '$pathPart'. Create a private application-data directory without reparse points."
        }
        $pathPart = [IO.Path]::GetDirectoryName($pathPart)
    }
    return $full
}

function Write-DnsJournal([string]$Path, [object]$Target, [object]$Original) {
    Initialize-DnsNative
    $entry = [ordered]@{
        version = 1
        interfaceIndex = $Target.Index
        interfaceGuid = $Target.Guid.ToString('D')
        originalMode = $Original.Mode
        originalServers = @($Original.Servers)
        appliedServers = @(Get-OwnedServers)
    }
    $staged = "$Path.$([guid]::NewGuid().ToString('N')).pending"
    $payload = [Text.Encoding]::UTF8.GetBytes(($entry | ConvertTo-Json -Compress))
    $created = $false
    try {
        $stream = [IO.FileStream]::new($staged, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, `
            [IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough)
        $created = $true
        try {
            $stream.Write($payload, 0, $payload.Length)
            $stream.Flush($true)
        } finally { $stream.Dispose() }
        [NeoRouteSystemDns.Native]::CommitNewJournal($staged, $Path)
        $created = $false
    } finally { if ($created) { [IO.File]::Delete($staged) } }
}

function Read-DnsJournal([string]$Path) {
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        if ($stream.Length -lt 2 -or $stream.Length -gt 16384) { throw 'Unexpected DNS journal size.' }
        $reader = [IO.StreamReader]::new($stream, [Text.UTF8Encoding]::new($false, $true))
        try { $entry = $reader.ReadToEnd() | ConvertFrom-Json -ErrorAction Stop }
        finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
    $savedGuid = [guid]::Empty
    if ($entry -isnot [pscustomobject] -or $entry.version -isnot [int] -and $entry.version -isnot [long] -or
        $entry.version -ne 1 -or ($entry.interfaceIndex -isnot [int] -and $entry.interfaceIndex -isnot [long]) -or
        $entry.interfaceIndex -le 0 -or $entry.interfaceIndex -gt [uint32]::MaxValue -or
        $entry.interfaceGuid -isnot [string] -or -not [guid]::TryParseExact($entry.interfaceGuid, 'D', [ref]$savedGuid) -or
        $savedGuid -eq [guid]::Empty -or $entry.originalMode -cnotin @('Automatic', 'Static') -or
        $entry.originalServers -isnot [array] -or $entry.appliedServers -isnot [array]) {
        throw 'Malformed or unsupported DNS recovery journal.'
    }
    $original = @($entry.originalServers | ForEach-Object { ConvertTo-ExactIPv4 $_ })
    $applied = @($entry.appliedServers | ForEach-Object { ConvertTo-ExactIPv4 $_ })
    if (($entry.originalMode -ceq 'Automatic') -ne ($original.Count -eq 0) -or
        $applied.Count -lt 1 -or (Test-DnsList $applied $original)) {
        throw 'Invalid original or owned IPv4 DNS state in the recovery journal.'
    }
    [pscustomobject]@{
        Target = [pscustomobject]@{ Index = [uint32]$entry.interfaceIndex; Guid = $savedGuid }
        Original = [pscustomobject]@{ Mode = $entry.originalMode; Servers = $original }
        Applied = [pscustomobject]@{ Mode = 'Static'; Servers = $applied }
    }
}

function Restore-OwnedDns([string]$Path) {
    if ($null -eq (Get-JournalAttributes $Path)) { return 'NO_JOURNAL: No NeoRoute DNS change to restore.' }
    try { $entry = Read-DnsJournal $Path }
    catch { throw "Cannot use the DNS recovery journal at '$Path'. Preserve it for manual recovery: $($_.Exception.Message)" }
    $target = $entry.Target
    $current = Read-AdapterDns $target
    if (Test-DnsState $current $entry.Original) {
        [IO.File]::Delete($Path)
        return "ALREADY_RESTORED: Original IPv4 DNS configuration verified on interface $($target.Index)."
    }
    if (-not (Test-DnsState $current (Get-OwnedDnsState $entry.Applied.Servers))) {
        # Набор серверов мог измениться по причинам вне нас (DHCP, смена сети).
        # Если наши адреса всё ещё присутствуют — возвращаем исходные настройки;
        # если нет, значит DNS изменил кто-то другой, и мы его не трогаем.
        $currentServers = @($current.Servers | ForEach-Object { ConvertTo-ExactIPv4 $_ })
        $ours = @($entry.Applied.Servers | ForEach-Object { ConvertTo-ExactIPv4 $_ })
        $stillOurs = $false
        foreach ($address in $ours) {
            if ($currentServers -contains $address) { $stillOurs = $true; break }
        }
        if (-not $stillOurs) {
            # Если изначально был DHCP (Automatic) и наших адресов больше нет,
            # значит система уже вернулась к автоматическим настройкам — журнал
            # закрываем, иначе он навсегда блокирует применение DoH.
            if ($entry.Original.Mode -ceq 'Automatic') {
                [IO.File]::Delete($Path)
                return "ALREADY_RESTORED: Interface $($target.Index) is back on automatic IPv4 DNS."
            }
            return "DEFERRED: IPv4 DNS on interface $($target.Index) was changed by another program; nothing restored."
        }
    }
    Set-AdapterDns $target $entry.Original.Servers
    if (-not (Test-DnsState (Read-AdapterDns $target) $entry.Original)) {
        throw "Original IPv4 DNS configuration could not be verified on interface $($target.Index)."
    }
    [IO.File]::Delete($Path)
    return "RESTORED: Original $($entry.Original.Mode) IPv4 DNS restored on interface $($target.Index)."
}

function Assert-OwnedDnsPolicy {
    # Свои адреса (например 127.0.0.1 для локального split-DNS) не требуют
    # Cloudflare DoH: проверка DoH применима только к режиму Cloudflare.
    if ($script:RequestedServers -and @($script:RequestedServers).Count -gt 0) { return }
    Assert-OwnedDnsPolicy
}

function Apply-OwnedDns([string]$Path, [uint32]$Index, [string]$Alias, [string]$NextHop) {
    if ($null -ne (Get-JournalAttributes $Path)) {
        throw "A DNS recovery journal already exists at '$Path'. Run Restore with that journal before applying again."
    }
    $target = Resolve-DnsAdapter -Index $Index -Alias $Alias
    Assert-DnsGateway $target $NextHop
    Assert-OwnedDnsPolicy
    $original = Read-AdapterDns $target
    $desired = Get-OwnedDnsState
    if (Test-DnsList $original.Effective $desired.Servers) {
        return "ALREADY_CONFIGURED: Cloudflare DoH configuration verified on interface $($target.Index); no change owned."
    }
    Write-DnsJournal $Path $target $original
    try {
        # Re-check all preconditions after committing the original state and
        # immediately before mutation; Windows has no DNS compare-and-swap API.
        Assert-OwnedDnsPolicy
        Assert-DnsGateway $target $NextHop
        if (-not (Test-DnsState (Read-AdapterDns $target) $original)) {
            throw "IPv4 DNS on interface $($target.Index) changed before apply. The change was not overwritten."
        }
    } catch {
        # This invocation has not attempted a DNS write, so it owns nothing.
        [IO.File]::Delete($Path)
        throw
    }
    try {
        Set-AdapterDns $target $desired.Servers
        if (-not (Test-DnsState (Read-AdapterDns $target) $desired)) {
            throw "Cloudflare IPv4 DNS configuration could not be verified on interface $($target.Index)."
        }
        Assert-DnsGateway $target $NextHop
        Assert-OwnedDnsPolicy
    } catch {
        $applyError = $_.Exception.Message
        try { $recovery = Restore-OwnedDns $Path }
        catch { throw "Apply failed: $applyError Recovery could not be verified: $($_.Exception.Message) Retry Restore with '$Path'." }
        throw "Apply failed: $applyError $recovery"
    }
    return "APPLIED: Cloudflare DoH configuration verified on interface $($target.Index)."
}


# --- NRPT: направляем в наш резолвер только домены профиля ---
# Системный DNS адаптера при этом не меняется. Если приложение упадёт,
# остальной интернет продолжит работать — пострадают только домены профиля.
$script:NrptTag = 'NeoRoute VPN split DNS'

function Remove-NeoRouteNrptRules {
    Get-DnsClientNrptRule -ErrorAction Stop |
        Where-Object { $_.Comment -eq $script:NrptTag } |
        ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force -ErrorAction Stop }
    if (Get-DnsClientNrptRule -ErrorAction Stop | Where-Object { $_.Comment -eq $script:NrptTag }) {
        throw 'NeoRoute NRPT rules remain after cleanup.'
    }
}

function Invoke-NrptApply([string]$JournalPath, [string]$Domains) {
    if (-not $Domains) { throw 'Domains are required for NrptApply.' }
    $path = Resolve-DnsJournalPath $JournalPath
    $namespaces = @()
    foreach ($raw in ($Domains -split ',')) {
        $name = $raw.Trim().TrimEnd('.').ToLowerInvariant()
        if (-not $name -or $name -notmatch '\.') { continue }
        # правило "*.domain" покрывает и сам домен
        if ($name.StartsWith('*.')) { $name = $name.Substring(2) }
        if ($name -notmatch '^[a-z0-9_-]+(\.[a-z0-9_-]+)+$') { throw 'Invalid DNS namespace.' }
        if ($namespaces -notcontains $name) { $namespaces += $name }
    }
    if (-not $namespaces) { throw 'No profile domains to route through the local resolver.' }
    Remove-NeoRouteNrptRules
    $record = [pscustomobject]@{ version = 1; namespaces = $namespaces }
    $record | ConvertTo-Json -Compress | Set-Content -LiteralPath $path -Encoding UTF8 -Force -ErrorAction Stop
    try {
        foreach ($ns in $namespaces) {
            foreach ($pattern in @($ns, ".$ns")) {
                Add-DnsClientNrptRule -Namespace $pattern -NameServers '127.0.0.1' `
                    -Comment $script:NrptTag -ErrorAction Stop | Out-Null
            }
        }
    } catch {
        $applyError = $_
        Invoke-NrptRestore $path | Out-Null
        throw $applyError
    }
    return "NRPT_APPLIED: $($namespaces.Count) domain(s) via 127.0.0.1"
}

function Invoke-NrptRestore([string]$JournalPath) {
    $path = Resolve-DnsJournalPath $JournalPath
    Remove-NeoRouteNrptRules
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction Stop }
    return 'NRPT_RESTORED: NeoRoute split-DNS rules removed.'
}

function Invoke-NeoRouteSystemDns {
    param([string]$Action, [string]$JournalPath, [uint32]$InterfaceIndex, [string]$InterfaceAlias, [string]$DomainList,
        [string]$ExpectedNextHop)
    if ($Action -in @('NrptApply', 'NrptRestore')) {
        if (-not $JournalPath) { throw 'JournalPath is required.' }
        if ($Action -ieq 'NrptApply') { return (Invoke-NrptApply $JournalPath $DomainList) }
        return (Invoke-NrptRestore $JournalPath)
    }
    if ($Action -notin @('Apply', 'Restore') -or -not $JournalPath) {
        throw 'Specify -Action Apply or Restore and -JournalPath <absolute persistent app-data file path>.'
    }
    if ($Action -ieq 'Apply') {
        if ((-not $InterfaceIndex) -eq [string]::IsNullOrWhiteSpace($InterfaceAlias)) {
            throw 'Apply requires exactly one explicit physical -InterfaceIndex or -InterfaceAlias.'
        }
        if ($ExpectedNextHop) {
            $ExpectedNextHop = ConvertTo-ExactIPv4 $ExpectedNextHop
            if ($ExpectedNextHop -eq '0.0.0.0') { throw 'ExpectedNextHop must be a nonzero IPv4 gateway.' }
        }
    } elseif ($InterfaceIndex -or $InterfaceAlias -or $ExpectedNextHop) {
        throw 'Restore takes no interface or gateway argument; it uses only the saved adapter identity.'
    }
    $Path = Resolve-DnsJournalPath $JournalPath
    $lockPath = Resolve-DnsJournalPath "$Path.lock"
    # Keep the lock filename after release, to avoid a race replacing it while
    # another process is opening it. The exclusive handle closes on a crash.
    try { $lock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) }
    catch { throw "Cannot lock the DNS journal at '$Path'. Ensure the private app-data directory is writable and no other helper is running: $($_.Exception.Message)" }
    try {
        if ($Action -ieq 'Restore' -and $null -eq (Get-JournalAttributes $Path)) {
            return 'NO_JOURNAL: No NeoRoute DNS change to restore.'
        }
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $admin = ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
        finally { $identity.Dispose() }
        if (-not $admin) { throw 'Run NeoRoute or this helper as Administrator to change/restore Windows adapter DNS.' }
        if ($Action -ieq 'Apply') { return (Apply-OwnedDns $Path $InterfaceIndex $InterfaceAlias $ExpectedNextHop) }
        return (Restore-OwnedDns $Path)
    } finally { $lock.Dispose() }
}

# Dot-sourcing defines functions without taking any action (offline tests).
if ($MyInvocation.InvocationName -ne '.') {
    $ErrorActionPreference = 'Stop'
    try { Invoke-NeoRouteSystemDns @PSBoundParameters; exit 0 }
    catch { [Console]::Error.WriteLine("System DNS: $($_.Exception.Message)"); exit 1 }
}
