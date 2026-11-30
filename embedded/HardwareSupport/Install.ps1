# The caller invokes this entry point only after a click on Install PawnIO.
function Test-WsdInstaller([string]$Path, $Expected) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'Offline PawnIO installer is missing from the package' }
    $hash=(Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($hash -ne $Expected.sha256) { throw 'PawnIO SHA256 does not match the pinned official release; execution refused' }
    $signature=Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $Expected.thumbprint -or $signature.SignerCertificate.Subject -ne $Expected.publisher) { throw ('PawnIO Authenticode verification failed: '+$signature.Status+'; '+$signature.StatusMessage) }
    return [ordered]@{sha256=$hash;signature=[string]$signature.Status;publisher=$signature.SignerCertificate.Subject;thumbprint=$signature.SignerCertificate.Thumbprint;path=$Path}
}
function Resolve-WsdInstallExit([int]$Code) {
    switch ($Code) {
        0 { 'INSTALLED' }
        {$_ -in @(1641,3010)} { 'REBOOT_REQUIRED' }
        1223 { 'CANCELLED' }
        default { 'INSTALLER_ERROR' }
    }
}
# Only documented source/network availability errors allow offline fallback.
function Resolve-WsdWinGetExit([int]$Code) {
    $hex='{0:X8}' -f $Code
    switch ($hex) {
        {$_ -in @('00000000','8A150061','8A15010D')} { 'INSTALLED' }
        {$_ -in @('000004C7','800704C7','8A15010C','8A150077')} { 'CANCELLED' }
        {$_ -in @('00000BC2','00000669','8A150109','8A15010A','8A15010B')} { 'REBOOT_REQUIRED' }
        {$_ -in @('8A15000F','8A150012','8A150015','8A150045','8A15004B')} { 'SOURCE_UNAVAILABLE' }
        {$_ -in @('8A150107','80072EE2','80072EE7','80072EFD','80072EFE','80072EFF')} { 'NETWORK_UNAVAILABLE' }
        default { 'INSTALLER_ERROR' }
    }
}
function Find-WsdWinGet {
    # Resolve the signed App Installer package for this user instead of searching PATH.
    $package=Get-AppxPackage -Name Microsoft.DesktopAppInstaller -ErrorAction SilentlyContinue |
        Where-Object { $_.PackageFamilyName -eq 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe' } |
        Select-Object -First 1
    if ($package -and $package.InstallLocation) {
        $path=Join-Path $package.InstallLocation 'winget.exe'
        if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
    }
    $null
}
function New-WsdPawnInstallerStart([string]$Executable, [string]$Source, [bool]$Elevated) {
    $start=[Diagnostics.ProcessStartInfo]::new()
    $start.FileName=$Executable
    if ($Source -eq 'winget') {
        $start.Arguments='install --id namazso.PawnIO --exact --source winget --silent --disable-interactivity --accept-package-agreements --accept-source-agreements'
    } else {
        $start.Arguments='-install -silent'
    }
    $start.UseShellExecute=-not $Elevated
    $start.CreateNoWindow=$Elevated
    if (-not $Elevated) {
        $start.Verb='runas'
        $start.WindowStyle=[Diagnostics.ProcessWindowStyle]::Hidden
    } elseif ($Source -eq 'winget') {
        $start.RedirectStandardOutput=$true
        $start.RedirectStandardError=$true
        $start.StandardOutputEncoding=[Text.UTF8Encoding]::new($false)
        $start.StandardErrorEncoding=[Text.UTF8Encoding]::new($false)
    }
    return $start
}
function Invoke-WsdPawnInstallerProcess($Start, [string]$LogDirectory, $Attempt) {
    $process=[Diagnostics.Process]::Start($Start)
    if ($null -eq $process) { throw 'Installer did not return a process handle' }
    try {
        $Attempt.installer_pid=$process.Id
        if ($Start.RedirectStandardOutput) {
            $out=$process.StandardOutput.ReadToEndAsync()
            $err=$process.StandardError.ReadToEndAsync()
        }
        # Never terminate an installer in the middle of a driver transaction.
        $process.WaitForExit()
        $Attempt.exit_code=$process.ExitCode
        if ($Start.RedirectStandardOutput) {
            $log=Join-Path $LogDirectory 'winget.log'
            try {
                [IO.File]::WriteAllText($log,($out.GetAwaiter().GetResult()+[Environment]::NewLine+$err.GetAwaiter().GetResult()),[Text.UTF8Encoding]::new($false))
                $Attempt.installer_stdout=$log
            } catch {
                $Attempt.log_error=$_.Exception.Message
            }
        }
    } finally { $process.Dispose() }
}
function Invoke-WsdPawnInstallAttempt([string]$Source, [string]$Executable, [string]$LogDirectory, $Manifest, $Record) {
    $attempt=[ordered]@{source=$Source;state='START_FAILED';exit_code=$null;exit_code_hex=$null;start_error=$null;error=$null;installer_pid=$null;installer_stdout=$null;log_error=$null;verification=$null}
    $lock=$null
    try {
        if ($Source -eq 'winget') {
            # Absence is an explicit result, not an unattempted setup with exit zero.
            if (-not $Executable) {
                $attempt.state='WINGET_UNAVAILABLE'
                $attempt.error='Microsoft Desktop App Installer (WinGet) is not available for this account'
                return
            }
            Stage 'InstallingWinGet'
        } else {
            $attempt.state='VERIFICATION_FAILED'
            Stage 'VerifyingFile'
            # Keep the exact verified file locked against replacement through process exit.
            $lock=[IO.File]::Open($Executable,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            $attempt.verification=Test-WsdInstaller $Executable $Manifest.installer
            $attempt.state='START_FAILED'
            Stage 'InstallingBundled'
        }
        $start=New-WsdPawnInstallerStart $Executable $Source $Record.elevated
        Invoke-WsdPawnInstallerProcess $start $LogDirectory $attempt
        if ($null -eq $attempt.exit_code) { throw 'Installer did not report an exit code' }
        $attempt.exit_code_hex='0x{0:X8}' -f $attempt.exit_code
        $attempt.state=if($Source -eq 'winget'){Resolve-WsdWinGetExit $attempt.exit_code}else{Resolve-WsdInstallExit $attempt.exit_code}
        if ($attempt.state -notin @('INSTALLED','CANCELLED','REBOOT_REQUIRED')) {
            $attempt.error=($Source+' exit code '+$attempt.exit_code_hex)
        }
    } catch {
        $ex=$_.Exception
        while ($ex.InnerException) { $ex=$ex.InnerException }
        if ($attempt.state -eq 'START_FAILED' -and $ex -is [ComponentModel.Win32Exception]) {
            $attempt.start_error=$ex.NativeErrorCode
            if ($ex.NativeErrorCode -eq 1223) { $attempt.state='CANCELLED' }
            elseif ($Source -eq 'winget' -and $ex.NativeErrorCode -in @(2,3,126,127)) { $attempt.state='WINGET_UNAVAILABLE' }
        }
        $attempt.error=$ex.Message
    } finally {
        if ($lock) { $lock.Dispose() }
        $Record.attempts+= $attempt
        foreach ($key in @('source','state','exit_code','exit_code_hex','start_error','error','installer_pid','installer_stdout','verification')) {
            $Record[$key]=$attempt[$key]
        }
    }
}
function Get-WsdPawnRestartEvidence($Probe) {
    if ($Probe.service_error -eq 3010) { return 'PawnIO service exit 3010' }
    $pending=Get-CimInstance Win32_PnPEntity -Filter "Service='PawnIO' AND ConfigManagerErrorCode=14" -OperationTimeoutSec 4 -ErrorAction SilentlyContinue |
        Where-Object { $_.Present } |
        Select-Object -First 1
    if ($pending) { return 'PawnIO CM_PROB_NEED_RESTART (14)' }
}
function Invoke-WsdPawnInstall([string]$Installer, [string]$LogDirectory, $Manifest, [switch]$Online) {
    $ErrorActionPreference='Stop'
    [IO.Directory]::CreateDirectory($LogDirectory) | Out-Null
    $record=[ordered]@{operation='PawnIO explicit install';source=$null;log_directory=$LogDirectory;started=(Get-Date).ToUniversalTime().ToString('o');state='ERROR';elevated=(Get-WsdIsAdmin);exit_code=$null;exit_code_hex=$null;start_error=$null;reboot_required=$false;restart_evidence=$null;verification=$null;before=$null;after=$null;error=$null;installer_pid=$null;installer_stdout=$null;attempts=@()}
    $mutex=$null; $owned=$false
    function Stage([string]$Name) { 'WSD_HW_PROGRESS '+(@{stage=$Name}|ConvertTo-Json -Compress) }
    try {
        Stage 'Checking'
        $mutex=[Threading.Mutex]::new($false,'Global\EXPC.HardwareMonitor.Reader')
        try {$owned=$mutex.WaitOne(0)} catch [Threading.AbandonedMutexException] { $owned=$true;Save-WsdHardwareAbort (Get-WsdPawnIo) 'Abandoned reader before install'; throw 'Previous hardware reader exited without releasing ownership; restart verification is required' }
        if (-not $owned) { throw 'Another hardware read or installation is still active; no second operation started' }
        $record.before=Get-WsdPawnIo
        if ($record.before.state -eq 'ACCESSIBLE') {
            $record.state='ALREADY_INSTALLED'
            $record.after=$record.before
        } elseif ($record.before.state -notin @('ABSENT','INCOMPATIBLE') -or $record.before.reader_gate -ne 'READY') {
            $record.state='PERMISSION_BLOCKED'
            $record.error='Installation not applicable: '+$record.before.state+' / '+$record.before.reader_gate_reason+' / '+$record.before.open_message
        } else {
            if ($Online) {
                Stage 'Preparing'
                Invoke-WsdPawnInstallAttempt 'winget' (Find-WsdWinGet) $LogDirectory $Manifest $record
                if ($record.state -in @('WINGET_UNAVAILABLE','SOURCE_UNAVAILABLE','NETWORK_UNAVAILABLE')) {
                    $record.after=Get-WsdPawnIo
                    if ($record.after.state -eq 'ACCESSIBLE') {
                        $record.state='ALREADY_INSTALLED'
                        $record.error=$null
                    } elseif ($record.after.state -in @('ABSENT','INCOMPATIBLE') -and $record.after.reader_gate -eq 'READY') {
                        Invoke-WsdPawnInstallAttempt 'embedded' $Installer $LogDirectory $Manifest $record
                    } else {
                        $record.state='PERMISSION_BLOCKED'
                        $record.error='Offline installation skipped: '+$record.after.state+' / '+$record.after.reader_gate_reason
                    }
                }
            } else {
                Invoke-WsdPawnInstallAttempt 'embedded' $Installer $LogDirectory $Manifest $record
            }
            if ($record.state -ne 'ALREADY_INSTALLED') {
                Stage 'VerifyingDriver'
                $record.after=Get-WsdPawnIo
            }
            if ($record.state -eq 'INSTALLED' -and $record.after.state -ne 'ACCESSIBLE') {
                # The WinGet manifest can classify setup exit 3010 as success.
                # Only a PawnIO-specific Windows signal can then confirm reboot.
                $record.restart_evidence=Get-WsdPawnRestartEvidence $record.after
                if ($record.restart_evidence) {
                    $record.state='REBOOT_REQUIRED'
                } else {
                    $record.state='INSTALLED_NOT_READY'
                    $record.error='Installer completed but device is not accessible: '+$record.after.state+' / '+$record.after.open_message
                }
            }
            $record.reboot_required=$record.state -eq 'REBOOT_REQUIRED'
        }
    } catch {
        if ($record.state -ne 'REBOOT_REQUIRED') { $record.state='ERROR' }
        $record.error=$_.Exception.Message
    } finally {
        if($owned){$mutex.ReleaseMutex()};if($mutex){$mutex.Dispose()}
        $record['finished']=(Get-Date).ToUniversalTime().ToString('o')
        $json=$record|ConvertTo-Json -Depth 12
        $path=Join-Path $LogDirectory 'PawnIO-install.json'
        [IO.File]::WriteAllText($path,$json,[Text.UTF8Encoding]::new($false))
    }
    'WSD_HW_RESULT '+($record|ConvertTo-Json -Depth 12 -Compress)
}
