# Session-scoped IPv4 host routes from the Windows DNS Client cache.
# READY means a valid context and a successful first reconciliation, not that any
# domain has resolved. This helper never initiates DNS queries (including DoH).
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ContextPath,
    [Parameter(Mandatory = $true)][string]$RulesPath,
    [Parameter(Mandatory = $true)][string]$StopPath,
    [Parameter(Mandatory = $true)][string]$SessionId,
    [Parameter(Mandatory = $true)][ValidateRange(1, 2147483647)][int]$ParentProcessId,
    [ValidateSet('only', 'exclude', IgnoreCase = $false)][string]$ExpectedMode
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$script:owned = @{}
$script:maxOwned = 20000
$script:lastDiagnostics = @{}
$script:parentStart = $null

function Write-Status([string]$message) {
    [Console]::Out.WriteLine($message)
    [Console]::Out.Flush()
}

function Write-Diagnostic([string]$kind, [string]$message) {
    # Retry a transient error on the next poll, but do not flood the GUI log.
    $now = [DateTime]::UtcNow
    if ($script:lastDiagnostics.ContainsKey($kind) -and
            ($now - $script:lastDiagnostics[$kind]).TotalSeconds -lt 5) { return }
    $script:lastDiagnostics[$kind] = $now
    $message = $message -replace '[^\x20-\x7E]', ' '
    if ($message.Length -gt 220) { $message = $message.Substring(0, 220) }
    Write-Status "$kind $message"
}

function Get-StopReason {
    if (Test-Path -LiteralPath $StopPath) { return 'stop-requested' }
    try {
        $parent = Get-Process -Id $ParentProcessId -ErrorAction Stop
        if ($null -eq $parent -or $parent.HasExited) { return 'parent-gone' }
        if ($null -eq $script:parentStart) { $script:parentStart = $parent.StartTime }
        if ($parent.StartTime -ne $script:parentStart) { return 'parent-gone' }
    } catch { return 'parent-gone' }
}

function Test-JsonInt($value) {
    return ($value -is [int] -or $value -is [long])
}

function ConvertTo-NetworkUInt([string]$ip) {
    if ($ip -cnotmatch '^([0-9]{1,3}\.){3}[0-9]{1,3}$') { return $null }
    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$parsed) -or
        $parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
        $parsed.ToString() -cne $ip) { return $null }
    $b = $parsed.GetAddressBytes()
    return ([uint32]$b[0] -shl 24) -bor ([uint32]$b[1] -shl 16) -bor ([uint32]$b[2] -shl 8) -bor [uint32]$b[3]
}

function Read-Context([string]$raw) {
    if (-not $raw -or -not $raw.TrimStart().StartsWith('{')) { throw 'invalid-context-json' }
    try { $data = ConvertFrom-Json -InputObject $raw }
    catch { throw 'invalid-context-json' }
    if (-not (Test-JsonInt $data.version) -or $data.version -ne 1) { throw 'unsupported-context-version' }
    if ($data.sessionId -isnot [string] -or
        -not [string]::Equals($data.sessionId, $SessionId, [StringComparison]::Ordinal)) { throw 'session-mismatch' }
    if ($data.mode -isnot [string] -or $data.mode -cnotin @('only', 'exclude') -or
        ($ExpectedMode -and $data.mode -cne $ExpectedMode)) { throw 'mode-mismatch' }
    if ($null -ne $data.PSObject.Properties['generation'] -and
        (-not (Test-JsonInt $data.generation) -or $data.generation -lt 1)) { throw 'invalid-generation' }
    if (-not (Test-JsonInt $data.tunnelIfIndex) -or $data.tunnelIfIndex -le 0 -or
        $data.tunnelIfIndex -gt [uint32]::MaxValue -or $data.tunnelNextHop -isnot [string] -or
        $null -eq (ConvertTo-NetworkUInt $data.tunnelNextHop)) { throw 'no-tunnel' }
    if ($data.mode -ceq 'exclude' -and
        (-not (Test-JsonInt $data.directIfIndex) -or $data.directIfIndex -le 0 -or
         $data.directIfIndex -gt [uint32]::MaxValue -or $data.directIfIndex -eq $data.tunnelIfIndex -or
         $data.directNextHop -isnot [string] -or $null -eq (ConvertTo-NetworkUInt $data.directNextHop))) {
        throw 'no-direct'
    }
    return $data
}

function Read-Rules {
    $exact = New-Object 'System.Collections.Generic.HashSet[string]'
    $suffix = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($line in (Get-Content -LiteralPath $RulesPath -Encoding UTF8)) {
        if ($line.TrimStart().StartsWith('#')) { continue }
        foreach ($piece in ($line -split '[,;]')) {
            $name = $piece.Trim().TrimEnd('.').ToLowerInvariant()
            if ($name -cmatch '^\*\.([a-z0-9_-]+(?:\.[a-z0-9_-]+)+)$') {
                [void]$suffix.Add($Matches[1])
            } elseif ($name -cmatch '^[a-z0-9_-]+(?:\.[a-z0-9_-]+)+$') {
                [void]$exact.Add($name)
            }
        }
    }
    return @{ Exact = $exact; Suffix = $suffix }
}

function Test-Domain($rules, [string]$name) {
    $name = $name.TrimEnd('.').ToLowerInvariant()
    if ($rules.Exact.Contains($name)) { return $true }
    # A wildcard matches the apex as well as subdomains, but not a partial label.
    while ($true) {
        if ($rules.Suffix.Contains($name)) { return $true }
        $dot = $name.IndexOf('.')
        if ($dot -lt 0) { return $false }
        $name = $name.Substring($dot + 1)
    }
}

function Get-TunnelExclusions($context) {
    if ($null -ne $context.serverNoRoute4 -and $context.serverNoRoute4 -isnot [array]) {
        throw 'invalid-serverNoRoute4'
    }
    foreach ($cidr in $context.serverNoRoute4) {
        if ($cidr -ceq '') { continue } # Older v1 publishers used [""] for an empty list.
        if ($cidr -isnot [string] -or $cidr -cnotmatch '^([^/]+)/([0-9]{1,2})$') {
            throw 'invalid-serverNoRoute4'
        }
        $network = ConvertTo-NetworkUInt $Matches[1]
        $length = [int]($cidr.Split('/')[1])
        if ($null -eq $network -or $length -gt 32) { throw 'invalid-serverNoRoute4' }
        $mask = if ($length -eq 0) { [uint32]0 } else { [uint32]([uint32]::MaxValue -shl (32 - $length)) }
        @{ Network = $network -band $mask; Mask = $mask }
    }
}

function Get-CandidatePrefixes($entries, $rules, $gateway, $exclusions) {
    $prefixes = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($entry in $entries) {
        if ([string]$entry.Type -cnotin @('A', '1') -or [string]$entry.Status -cnotin @('Success', '0')) { continue }
        if (-not (Test-Domain $rules ([string]$entry.Entry))) { continue }
        $address = [string]$entry.Data
        $numeric = ConvertTo-NetworkUInt $address
        if ($null -eq $numeric -or $numeric -eq 0 -or ($null -ne $gateway -and $numeric -eq $gateway)) { continue }
        $excluded = $false
        foreach ($item in $exclusions) {
            if (($numeric -band $item.Mask) -eq $item.Network) { $excluded = $true; break }
        }
        if (-not $excluded -and $prefixes.Add("$address/32")) { "$address/32" }
    }
}

function Get-RouteSnapshot([uint32]$ifIndex, [string]$nextHop) {
    $snapshot = @{}
    # Query the store without a prefix filter: no corresponding row is a normal
    # absence, whereas a failed cmdlet must never be treated as an empty table.
    foreach ($row in (Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop)) {
        if ($row.InterfaceIndex -eq $ifIndex -and $row.NextHop -ceq $nextHop) {
            $snapshot[[string]$row.DestinationPrefix] = $row
        }
    }
    return $snapshot
}

function Get-RouteFingerprint($route) {
    # NetTCPIP offers no ownership cookie. Changes to a tuple's known attributes
    # indicate replacement/foreign ownership. An identical replacement between
    # observations cannot be distinguished; never acquire ownership from a query.
    return "$($route.Protocol)|$($route.RouteMetric)|$($route.Publish)"
}

function Update-OwnedRoutes($snapshot) {
    foreach ($prefix in @($script:owned.Keys)) {
        if (-not $snapshot.ContainsKey($prefix) -or
            $script:owned[$prefix] -cne (Get-RouteFingerprint $snapshot[$prefix])) {
            [void]$script:owned.Remove($prefix)
        }
    }
}

function Add-OwnedRoute([string]$prefix, [uint32]$ifIndex, [string]$nextHop) {
    if ($script:owned.Count -ge $script:maxOwned) {
        Write-Diagnostic 'ROUTE-LIMIT' "$($script:maxOwned) owned routes; $prefix not added"
        return $false
    }
    try {
        # Never adopt a matching tuple after a failed create, including the race
        # where another writer inserted it after our route-table snapshot.
        $created = New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $ifIndex -NextHop $nextHop `
            -PolicyStore ActiveStore -ErrorAction Stop
        if ($null -eq $created) { throw 'route creation returned no instance' }
        $script:owned[$prefix] = Get-RouteFingerprint $created
        return $true
    } catch {
        Write-Diagnostic 'ROUTE-FAIL' "$prefix if=$ifIndex hop=$nextHop : $($_.Exception.Message)"
        return $false
    }
}

function Remove-OwnedRoutes([uint32]$ifIndex, [string]$nextHop) {
    if ($script:owned.Count -eq 0) { return 0 }
    try {
        $snapshot = Get-RouteSnapshot $ifIndex $nextHop
        Update-OwnedRoutes $snapshot
        if ($script:owned.Count -eq 0) { return 0 }
        $routes = @(foreach ($prefix in $script:owned.Keys) { $snapshot[$prefix] })
        # One call; verify all remaining routes even if one deletion fails.
        $deletionErrors = @()
        Remove-NetRoute -InputObject $routes -Confirm:$false -ErrorAction SilentlyContinue `
            -ErrorVariable deletionErrors | Out-Null
        if ($deletionErrors.Count -gt 0) { Write-Diagnostic 'CLEANUP-FAIL' $deletionErrors[0].Exception.Message }
    } catch {
        Write-Diagnostic 'CLEANUP-FAIL' $_.Exception.Message
    }
    try { Update-OwnedRoutes (Get-RouteSnapshot $ifIndex $nextHop) }
    catch { Write-Diagnostic 'CLEANUP-FAIL' $_.Exception.Message }
    return $script:owned.Count
}

function Get-ContextStopReason([string]$accepted) {
    $reason = Get-StopReason
    if ($reason) { return $reason }
    if (-not (Test-Path -LiteralPath $ContextPath -PathType Leaf)) { return 'context-gone' }
    try {
        $current = Get-Content -LiteralPath $ContextPath -Raw -Encoding UTF8
        # Published context is immutable for a helper lifetime. Treat changes
        # (including a generation change) as cancellation, not a policy switch.
        if (-not [string]::Equals($current, $accepted, [StringComparison]::Ordinal)) { return 'context-changed' }
    } catch {
        if (-not (Test-Path -LiteralPath $ContextPath -PathType Leaf)) { return 'context-gone' }
        Write-Diagnostic 'CTXERROR' 'context-unreadable'
        return 'context-changed'
    }
}

$stopReason = 'error'
$exitCode = 0
$ifIndex = 0
$nextHop = ''
try {
    $raw = $null
    $waiting = [System.Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $reason = Get-StopReason
        if ($reason) { $stopReason = $reason; break }
        if (Test-Path -LiteralPath $ContextPath -PathType Leaf) {
            try {
                $raw = Get-Content -LiteralPath $ContextPath -Raw -Encoding UTF8
                $context = Read-Context $raw
                $stopReason = ''
            } catch {
                $stopReason = if ($_.Exception.Message -in @('no-direct', 'no-tunnel')) { $_.Exception.Message } else { 'invalid-context' }
                Write-Diagnostic 'CTXERROR' $_.Exception.Message
                $exitCode = 2
            }
            break
        }
        if ($waiting.ElapsedMilliseconds -ge 40000) {
            $stopReason = 'no-context'
            Write-Diagnostic 'CTXERROR' 'context-not-published-at-explicit-path'
            $exitCode = 2
            break
        }
        Start-Sleep -Milliseconds 250
    }

    if (-not $stopReason) {
        $direct = $context.mode -ceq 'exclude'
        $ifIndex = if ($direct) { [uint32]$context.directIfIndex } else { [uint32]$context.tunnelIfIndex }
        $nextHop = if ($direct) { $context.directNextHop } else { $context.tunnelNextHop }
        $exclusions = @()
        if (-not $direct) { $exclusions = @(Get-TunnelExclusions $context) }
        $gateway = ConvertTo-NetworkUInt ([string]$context.vpnGateway)
        try { $rules = Read-Rules }
        catch { Write-Diagnostic 'RULES-ERROR' $_.Exception.Message; $stopReason = 'no-rules'; $exitCode = 2 }
        if (-not $stopReason -and ($rules.Exact.Count + $rules.Suffix.Count) -eq 0) {
            Write-Diagnostic 'RULES-ERROR' 'no valid domain rules'
            $stopReason = 'no-rules'
            $exitCode = 2
        }
    }

    $ready = $false
    while (-not $stopReason) {
        $stopReason = Get-ContextStopReason $raw
        if ($stopReason) { break }
        $phase = 'CACHE-ERROR'
        try {
            # Enumerating without a WMI A filter allows a truly empty cache to
            # return no rows, not a filter-specific no-match error.
            $entries = @(Get-DnsClientCache -ErrorAction Stop)
            $prefixes = @(Get-CandidatePrefixes $entries $rules $gateway $exclusions)
            $phase = 'ROUTE-QUERY-FAIL'
            $snapshot = Get-RouteSnapshot $ifIndex $nextHop
            Update-OwnedRoutes $snapshot
            if ($direct -and (-not $snapshot.ContainsKey('0.0.0.0/0') -or $snapshot['0.0.0.0/0'].State -eq 'Dead')) {
                Write-Diagnostic 'DIRECT-MISSING' "configured direct default route absent or dead: if=$ifIndex hop=$nextHop"
                $stopReason = 'no-direct'
                $exitCode = 2
                break
            }
            $ok = $true
            foreach ($prefix in $prefixes) {
                # Already present (owned or not) needs no add. If removed, a
                # later cache poll can create it again rather than skipping it.
                if ($snapshot.ContainsKey($prefix)) { continue }
                $stopReason = Get-ContextStopReason $raw
                if ($stopReason) { break }
                if (-not (Add-OwnedRoute $prefix $ifIndex $nextHop)) {
                    $ok = $false
                    if ($script:owned.Count -ge $script:maxOwned) { break }
                }
            }
            if (-not $stopReason) { $stopReason = Get-ContextStopReason $raw }
            if ($ok -and -not $ready -and -not $stopReason) { Write-Status 'READY'; $ready = $true }
        } catch { Write-Diagnostic $phase $_.Exception.Message }
        if (-not $stopReason) { Start-Sleep -Milliseconds 400 }
    }
} catch {
    Write-Diagnostic 'HELPER-ERROR' $_.Exception.Message
    $stopReason = 'error'
    $exitCode = 2
} finally {
    $remaining = Remove-OwnedRoutes $ifIndex $nextHop
    Write-Status "STOPPED $stopReason $remaining"
    if ($remaining -gt 0) { $exitCode = 1 }
}
exit $exitCode
