# Query-only Windows facts. Embedded in the worker; never dot-sources external code.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$script:Rows = [System.Collections.Generic.List[object]]::new()
# Whether this query runs with an elevated (administrator) token. Without it, an
# access denial from a query Windows reserves for administrators is the expected result
# of the rights mode, not a device or provider fault, and is reported as such.
$script:Elevated = $false
try { $script:Elevated = ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { $script:Elevated = $false }
function Add-Number($Id,$Group,$Unit,$Value,$Source,$Hardware,$Notes=@(),$Kind='measured',$Reason='Windows did not report this field',$Scale=1.0,$RawUnit=$Unit) {
    $raw=$null; $normal=$null; $state='NO_DATA'; $confidence='low'
    if ($null -ne $Value) {
        $raw=[double]$Value
        if ([double]::IsNaN($raw) -or [double]::IsInfinity($raw) -or $raw -eq 4294967295 -or [Math]::Abs($raw) -eq 2147483648) { $raw=$null }
        else { $normal=$raw*$Scale; $state=if($normal -eq 0){'ZERO'}else{'OK'}; $confidence='medium'; $Reason=$null }
    }
    if($Kind -eq 'derived'){$raw=$null}
    $script:Rows.Add([ordered]@{id=$Id;label=$Id;group=$Group;unit=$Unit;state=$state;value=$normal;raw_value=$raw;raw_unit=$RawUnit;hardware_id=$Hardware;sensor=($Source+':'+$Id);source=$Source;ts=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds();kind=$Kind;confidence=$confidence;reason=$Reason;notes=@($Notes)})
}
function Get-QueryFailureClass($Status) {
    # Windows PowerShell may expose the numeric CIM status instead of its enum name.
    # CIM 2/5 are AccessDenied/InvalidClass, NOT Win32 error 2/5.
    $number=$null
    try { $number=[int]$Status } catch { }
    if ($number -eq 2 -or [string]$Status -eq 'AccessDenied') { return 'ACCESS_DENIED' }
    if ($number -in @(3,5,7,14,16,17) -or [string]$Status -in @('InvalidClass','InvalidNamespace','NotSupported','QueryLanguageNotSupported','MethodNotAvailable','MethodNotFound')) { return 'UNSUPPORTED' }
    if ($number -eq 6 -or [string]$Status -eq 'NotFound') { return 'UNAVAILABLE' }
    return 'ERROR'
}
function Set-QueryFailure($Status) {
    $last=$script:Rows[$script:Rows.Count-1]
    $class=Get-QueryFailureClass $Status
    if ($class -eq 'ACCESS_DENIED' -and -not $script:Elevated) {
        # Expected in normal limited mode: no value, not counted as an error.
        $last.state='NO_DATA'; $last.value=$null; $last.raw_value=$null
        $last.reason='ACCESS_DENIED_EXPECTED: requires an elevated (administrator) token; normal limited mode, not a device fault; '+$last.reason
        return
    }
    $last.state=switch($class){'UNSUPPORTED'{'UNSUPPORTED'};'UNAVAILABLE'{'NO_DATA'};default{'ERROR'}}
    $last.value=$null; $last.raw_value=$null
    if ($class -eq 'ACCESS_DENIED') { $last.reason='ACCESS_DENIED: refused even with an elevated token (policy, provider or device fault); '+$last.reason; return }
    $last.reason=$class+': '+$last.reason
}
function Query-Class($Class,$Namespace='root/cimv2') {
    try { return @(Get-CimInstance -Namespace $Namespace -ClassName $Class -OperationTimeoutSec 5 -ErrorAction Stop | Select-Object -First 256) }
    catch { Add-Number ('query.'+$Class) 'System' '' $null ('CIM/'+$Namespace+'/'+$Class) 'windows' @() 'measured' ('Query failed: '+$_.Exception.GetType().Name+'; HRESULT='+$_.Exception.HResult+'; CIMStatus='+$_.Exception.StatusCode); Set-QueryFailure $_.Exception.StatusCode; return @() }
}
function Get-DeviceProfile($PcType,$OsProduct,$Chassis) {
    if ($PcType -in @(4,5,7) -or $OsProduct -in @(2,3)) { return 'SERVER' }
    if ($PcType -eq 2 -or @($Chassis | Where-Object {$_ -in @(8,9,10,14,30,31,32)}).Count) { return 'LAPTOP' }
    if ($PcType -eq 3) { return 'WORKSTATION' }
    if ($PcType -eq 1 -or @($Chassis | Where-Object {$_ -in @(3,4,5,6,7,13,15,16)}).Count) { return 'DESKTOP' }
    return 'UNKNOWN'
}
function Add-BatteryDetails($Static,$Full,$Status,$Hardware) {
    $src='CIM/root/wmi/BatteryStaticData+BatteryFullChargedCapacity+BatteryStatus'
    $absolute=($null -ne $Static -and $null -ne $Static.Capabilities -and (([uint32]$Static.Capabilities -band 0x40000000) -eq 0))
    $capacityUnit=if($absolute){'Wh'}else{'relative'}; $scale=if($absolute){0.001}else{1.0}; $rawUnit=if($absolute){'mWh'}else{'relative'}
    $design=$Static.DesignedCapacity; $fullCapacity=$Full.FullChargedCapacity
    if ($design -eq 0){$design=$null}; if($fullCapacity -eq 0){$fullCapacity=$null}
    $base=$Hardware.Replace('/','.')
    $note=if($absolute){'Firmware-reported capacities; no charge calibration performed'}else{'Capacity unit cannot be verified as mWh; relative values only'}
    Add-Number ($base+'.design_capacity') 'Battery' $capacityUnit $design $src $Hardware @($note) 'measured' 'Design capacity unavailable' $scale $rawUnit
    Add-Number ($base+'.full_charge_capacity') 'Battery' $capacityUnit $fullCapacity $src $Hardware @($note) 'measured' 'Full capacity unavailable' $scale $rawUnit
    Add-Number ($base+'.remaining_capacity') 'Battery' $capacityUnit $Status.RemainingCapacity $src $Hardware @($note) 'measured' 'Remaining capacity unavailable' $scale $rawUnit
    $health=$null
    if($absolute -and $null -ne $design -and $null -ne $fullCapacity -and $design -gt 0 -and $design -ne 4294967295 -and $fullCapacity -ne 4294967295) { $health=100.0*[double]$fullCapacity/[double]$design }
    Add-Number ($base+'.health_capacity_ratio') 'Battery' '%' $health $src $Hardware @('Capacity ratio, not a battery safety verdict; values above 100 are retained',('Design raw='+$design+'; Full raw='+$fullCapacity+'; unit='+$rawUnit)) 'derived' 'Compatible absolute capacities unavailable'
    $wear=if($null -ne $health){100.0-$health}else{$null}
    Add-Number ($base+'.wear_capacity_loss') 'Battery' '%' $wear $src $Hardware @('100 - full/design * 100; no clamp; no independent health verdict') 'derived' 'Compatible absolute capacities unavailable'
    $rate=$null; $rateScale=0.001
    if ($absolute -and $Status.Charging -and -not $Status.Discharging -and $null -ne $Status.ChargeRate -and $Status.ChargeRate -ge 0) { $rate=$Status.ChargeRate }
    elseif($absolute -and $Status.Discharging -and -not $Status.Charging -and $null -ne $Status.DischargeRate -and $Status.DischargeRate -ge 0 -and $Status.DischargeRate -ne 4294967295){$rate=[double]$Status.DischargeRate; $rateScale=-0.001}
    Add-Number ($base+'.rate') 'Battery' 'W' $rate $src $Hardware @('Positive=charging; negative=discharging; no rate inferred from AC state') 'measured' 'Rate or direction unavailable' $rateScale 'mW'
    $voltage=$Status.Voltage; if($voltage -eq 0){$voltage=$null}
    Add-Number ($base+'.voltage') 'Battery' 'V' $voltage $src $Hardware @() 'measured' 'Current voltage unavailable' 0.001 'mV'
}
if ($PowerLabDefinitionsOnly) { return }
switch ($PowerLabSection) {
 'facts' {
    $cs=@(Query-Class 'Win32_ComputerSystem'); $os=@(Query-Class 'Win32_OperatingSystem'); $en=@(Query-Class 'Win32_SystemEnclosure')
    $profile=Get-DeviceProfile $cs.PCSystemType $os.ProductType @($en.ChassisTypes)
    Add-Number 'system.profile' 'System' '' $(if($profile -eq 'UNKNOWN'){$null}else{1}) 'CIM/ComputerSystem+OperatingSystem+SystemEnclosure' 'windows/system' @($profile) 'measured' 'Device type not determined from firmware/OS'
    foreach($cpu in @(Query-Class 'Win32_Processor')) {
      $id='windows/cpu/'+$cpu.DeviceID
      Add-Number ('cpu.identity.'+$cpu.DeviceID) 'CPU' '' 1 'CIM/Win32_Processor' $id @([string]$cpu.Manufacturer,[string]$cpu.Name)
    }
    $i=0
    foreach($ram in @(Query-Class 'Win32_PhysicalMemory')) {
      $id='smbios/memory/'+$i; $base='ram.module.'+$i; $notes=@([string]$ram.DeviceLocator,[string]$ram.BankLabel,[string]$ram.Manufacturer,[string]$ram.PartNumber)
      Add-Number ($base+'.capacity') 'RAM' 'bytes' $ram.Capacity 'CIM/Win32_PhysicalMemory.Capacity' $id $notes
      $current=$ram.ConfiguredClockSpeed; if($current -eq 0){$current=$null}
      $rated=$ram.Speed; if($rated -eq 0){$rated=$null}
      Add-Number ($base+'.configured_speed') 'RAM' 'MT/s' $current 'SMBIOS via CIM/Win32_PhysicalMemory.ConfiguredClockSpeed' $id $notes
      Add-Number ($base+'.rated_speed') 'RAM' 'MT/s' $rated 'SMBIOS via CIM/Win32_PhysicalMemory.Speed' $id $notes
      $type=$ram.SMBIOSMemoryType; if($type -in @(0,1,2)){$type=$null}
      Add-Number ($base+'.smbios_type') 'RAM' 'SMBIOS enum' $type 'CIM/Win32_PhysicalMemory.SMBIOSMemoryType' $id @('26=DDR4; 34=DDR5; facts only; XMP/JEDEC/stability verdict belongs to WinDiag')
      $i++
    }
    foreach($gpu in @(Query-Class 'Win32_VideoController')) {
      $id='windows/gpu/'+$gpu.DeviceID
      Add-Number ('gpu.identity.'+$gpu.DeviceID) 'GPU' '' 1 'CIM/Win32_VideoController' $id @([string]$gpu.AdapterCompatibility,[string]$gpu.Name,'Integrated/discrete classification not guessed from name')
    }
    foreach($board in @(Query-Class 'Win32_BaseBoard')) {
      Add-Number 'motherboard.identity' 'Motherboard' '' 1 'CIM/Win32_BaseBoard' 'smbios/baseboard' @([string]$board.Manufacturer,[string]$board.Product)
    }
 }
 'battery-detail' {
    $static=@(Query-Class 'BatteryStaticData' 'root/wmi'); $full=@(Query-Class 'BatteryFullChargedCapacity' 'root/wmi'); $states=@(Query-Class 'BatteryStatus' 'root/wmi'); $i=0
    foreach($s in $static) {
      $f=@($full|Where-Object {$_.InstanceName -eq $s.InstanceName}); $b=@($states|Where-Object {$_.InstanceName -eq $s.InstanceName})
      if($f.Count -ne 1){$f=@($null)};if($b.Count -ne 1){$b=@($null)}
      Add-BatteryDetails $s $f[0] $b[0] ('battery/'+$i); $i++
    }
    if($static.Count -eq 0){ Add-Number 'battery.details' 'Battery' '' $null 'CIM/root/wmi' 'windows/battery' @() 'measured' 'No battery details reported; absent battery or unavailable provider' }
 }
 'storage' {
    try {
      $disks=@(Get-PhysicalDisk -ErrorAction Stop | Select-Object -First 128)
      foreach($disk in $disks) {
        $id='storage/'+$disk.DeviceId; $value=$null; $failureStatus=$null; $why='Temperature not reported'; $notes=@([string]$disk.BusType,[string]$disk.FriendlyName,'Storage provider temperature, not a direct NVMe SMART log read')
        try {$c=Get-StorageReliabilityCounter -PhysicalDisk $disk -ErrorAction Stop; $value=$c.Temperature; if($value -eq 0){$value=$null;$why='Provider returned zero; unsupported counter cannot be distinguished from a zero reading'}}
        catch {$failureStatus=$_.Exception.StatusCode; $why='Storage query failed: '+$_.Exception.GetType().Name+'; HRESULT='+$_.Exception.HResult+'; CIMStatus='+$_.Exception.StatusCode}
        Add-Number ('storage.'+$disk.DeviceId+'.temperature') 'Storage' 'degC' $value 'Windows/StorageReliabilityCounter.Temperature' $id $notes 'measured' $why
        if($why.StartsWith('Storage query failed:')){Set-QueryFailure $failureStatus}
      }
      if($disks.Count -eq 0){Add-Number 'storage.discovery' 'Storage' '' $null 'Windows/Storage' 'windows/storage' @() 'measured' 'No physical disks reported'}
    } catch {Add-Number 'storage.discovery' 'Storage' '' $null 'Windows/Storage' 'windows/storage' @() 'measured' ('Storage discovery failed: '+$_.Exception.GetType().Name+'; HRESULT='+$_.Exception.HResult+'; CIMStatus='+$_.Exception.StatusCode); Set-QueryFailure $_.Exception.StatusCode}
 }
 default {throw 'Unknown query-only section'}
}
[ordered]@{metrics=@($script:Rows.ToArray())} | ConvertTo-Json -Depth 8 -Compress
