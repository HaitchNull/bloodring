param(
    [Parameter(Mandatory = $true)]
    [string]$Exe
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $Exe)) {
    throw "smoke_windows: missing executable: $Exe"
}
$Exe = (Resolve-Path -LiteralPath $Exe).Path

$versionLine = & $Exe --version
if ($LASTEXITCODE -ne 0) {
    throw "smoke_windows: --version failed"
}
if (-not ($versionLine -match '^bring ([0-9]+\.[0-9]+\.[0-9]+)$')) {
    throw "smoke_windows: unexpected version output: $versionLine"
}
$version = $Matches[1]

function Invoke-Bring {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments,
        [byte[]]$InputBytes = $null
    )
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $Exe
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    foreach ($a in $Arguments) {
        $psi.ArgumentList.Add($a)
    }
    $p = [System.Diagnostics.Process]::Start($psi)
    if ($null -ne $InputBytes) {
        $p.StandardInput.BaseStream.Write($InputBytes, 0, $InputBytes.Length)
    }
    $p.StandardInput.Close()
    $stdout = $p.StandardOutput.ReadToEnd()
    $stderr = $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    [pscustomobject]@{
        Code = $p.ExitCode
        Stdout = $stdout
        Stderr = $stderr
    }
}

$service = "com.bloodring.ci.$PID"
$account = "ci-account"
$secretText = "ci-s3cr3t-123"
$secretBytes = [System.Text.Encoding]::UTF8.GetBytes($secretText)

try {
    $r = Invoke-Bring -Arguments @("set", "--stdin", $service, $account) -InputBytes $secretBytes
    if ($r.Code -ne 0) {
        throw "smoke_windows: set failed ($($r.Code)): $($r.Stderr)"
    }

    $r = Invoke-Bring -Arguments @("has", $service, $account)
    if ($r.Code -ne 0) {
        throw "smoke_windows: has failed after set ($($r.Code)): $($r.Stderr)"
    }

    Set-Clipboard -Value "sentinel"
    $r = Invoke-Bring -Arguments @("get", "--quiet", $service, $account)
    if ($r.Code -ne 0) {
        throw "smoke_windows: get failed ($($r.Code)): $($r.Stderr)"
    }
    $clip = Get-Clipboard -Raw
    if ($clip -ne $secretText) {
        throw "smoke_windows: clipboard mismatch: '$clip'"
    }

    $r = Invoke-Bring -Arguments @("get", "--fd", "1", $service, $account)
    if ($r.Code -ne 2) {
        throw "smoke_windows: --fd 1 was not refused ($($r.Code))"
    }

    $r = Invoke-Bring -Arguments @("delete", $service, $account)
    if ($r.Code -ne 0) {
        throw "smoke_windows: delete failed ($($r.Code)): $($r.Stderr)"
    }

    $r = Invoke-Bring -Arguments @("has", $service, $account)
    if ($r.Code -ne 1) {
        throw "smoke_windows: has should return 1 after delete ($($r.Code))"
    }
} finally {
    $null = Invoke-Bring -Arguments @("delete", $service, $account)
}

Write-Host "smoke_windows: OK (bring $version)"
