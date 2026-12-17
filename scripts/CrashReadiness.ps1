# Invoked only with a numeric mode. Mode 0 is strictly read-only.
$ErrorActionPreference='Stop'
$base=[Microsoft.Win32.Registry]::LocalMachine
$key='SYSTEM\CurrentControlSet\Control\CrashControl'
$store='SOFTWARE\EXPC\WinDiag\LastCrashConfiguration'
$k=$base.OpenSubKey($key,($Mode -ne 0))
if(!$k){throw 'CrashControl unavailable'}
$keys=@('CrashDumpEnabled','FilterPages')
function Get-Values($reg) {
    foreach($n in $keys){
        $present=$reg.GetValueNames() -contains $n
        if($present){$kind=[string]$reg.GetValueKind($n);$v=$reg.GetValue($n,$null,1)}else{$kind='Missing';$v=$null}
        [pscustomobject]@{name=$n;kind=$kind;value=$v}
    }
}
function Get-Fingerprint($values){
 $sha=[Security.Cryptography.SHA256]::Create()
 try{[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($values|ConvertTo-Json -Compress -Depth 5)))).Replace('-','')}finally{$sha.Dispose()}
}
function Set-Values($values){
 foreach($item in $values){
  if($item.name -notin $keys){throw 'Bad name'}
  if($item.kind -eq 'Missing'){$k.DeleteValue($item.name,$false)}
  else{$k.SetValue($item.name,$item.value,[Microsoft.Win32.RegistryValueKind]$item.kind)}
 }
 $k.Flush()
 if((Get-Fingerprint @(Get-Values $k)) -ne (Get-Fingerprint $values)){throw 'Registry verification failed'}
}
$cur=@(Get-Values $k)
$hash=Get-Fingerprint $cur
$backup=$base.OpenSubKey($store)
$boot=$null
$os=$null
try{$os=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 5; $boot=$os.LastBootUpTime.ToUniversalTime().Ticks}catch{}
$action=''
if($Mode -ne 0){
 if(!$Expected -or $Expected -cne $hash){throw 'Settings changed. Reload before saving.'}
 if($Mode -eq -1){
    if(!$backup -or $backup.GetValue('After') -cne $hash){throw 'Rollback conflict'}
    $values=@(Get-Values $backup)
    if((Get-Fingerprint $values) -cne $backup.GetValue('Before')){throw 'Backup verification failed'}
    $action='RESTORED'
 }elseif($Mode -in @(1,2,3,7,10)){
    if($backup -and $backup.GetValue('After') -ceq $hash){throw 'Restore the last change first.'}
    $type=if($Mode -eq 10){1}else{$Mode}
    $filter=if($Mode -eq 10){1}else{0}
    $values=@([pscustomobject]@{name=$keys[0];kind='DWord';value=$type},[pscustomobject]@{name=$keys[1];kind='DWord';value=$filter})
    if((Get-Fingerprint $values) -ceq $hash){throw 'Already configured'}
    $b=$base.CreateSubKey($store)
    try{
     foreach($item in $cur){
        if($item.kind -eq 'Missing'){$b.DeleteValue($item.name,$false)}
        else{$b.SetValue($item.name,$item.value,[Microsoft.Win32.RegistryValueKind]$item.kind)}
     }
     $b.SetValue('Before',$hash)
     $b.SetValue('After',(Get-Fingerprint $values))
     $b.Flush()
     if((Get-Fingerprint @(Get-Values $b)) -cne $hash){throw 'Backup verification failed'}
    }finally{$b.Dispose()}
    $action='APPLIED'
 }else{throw 'Unsupported mode'}
 if((Get-Fingerprint @(Get-Values $k)) -cne $hash){throw 'Concurrent edit'}
 try{Set-Values $values}catch{Set-Values $cur;throw}
 $b=$base.OpenSubKey($store,$true)
 if($action -eq 'RESTORED'){$b.DeleteValue('After',$false)}
 $b.SetValue('Changed',[DateTime]::UtcNow.Ticks,[Microsoft.Win32.RegistryValueKind]::QWord)
 $b.Dispose()
 $backup=$base.OpenSubKey($store)
 $hash=Get-Fingerprint @(Get-Values $k)
}
$modeNow=$k.GetValue('CrashDumpEnabled',$null)
$filterNow=$k.GetValue('FilterPages',0)
$dir=[string]$k.GetValue('MinidumpDir','%SystemRoot%\Minidump')
$file=[string]$k.GetValue('DumpFile','%SystemRoot%\MEMORY.DMP')
$dest=if($modeNow -eq 3){$dir}else{[IO.Path]::GetDirectoryName($file)}
$free=$null;$available=$null
if($dest -match '^[a-zA-Z]:\\'){
 try{$drive=[IO.DriveInfo]::new($dest.Substring(0,1));if($drive.IsReady -and $drive.DriveType -eq 'Fixed'){
    $free=[long]($drive.AvailableFreeSpace/1MB)
    $available=Test-Path -LiteralPath $dest -PathType Container -ErrorAction Stop
 }}catch{}
}
$pf=$null;$managed=$null;$ram=$null
try{
 $cs=Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 4
 $ram=[long][math]::Ceiling($cs.TotalPhysicalMemory/1MB)
 $managed=$cs.AutomaticManagedPagefile
 $pf=@(Get-CimInstance Win32_PageFileUsage -OperationTimeoutSec 4|ForEach-Object {[pscustomobject]@{size=$_.AllocatedBaseSize;volume=$_.Name.Substring(0,2);system=$_.Name.StartsWith($env:SystemDrive,[StringComparison]::OrdinalIgnoreCase)}})
}catch{}
$failures=$null
try{$failures=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='volmgr';Id=46,49,161;StartTime=(Get-Date).AddDays(-30)} -MaxEvents 50 -ErrorAction Stop|ForEach-Object {"$($_.TimeCreated.ToString('s')) volmgr/$($_.Id) #$($_.RecordId)"})}
catch{if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){$failures=@()}}
$pending=$null
if($boot){$pending=$false;if($backup){$pending=$backup.GetValue('Changed',0) -gt $boot}}
[ordered]@{
 type=$modeNow; filter=$filterNow; auto=$k.GetValue('AutoReboot',$null); keep=$k.GetValue('AlwaysKeepMemoryDump',$null);overwrite=$k.GetValue('Overwrite',$null);
 file=$file;mini=$dir;accessible=$available;free_mib=$free;ram_mib=$ram;pagefiles=$pf;managed=$managed;
 dedicated=[string]$k.GetValue('DedicatedDumpFile','');dedicated_mib=$k.GetValue('DumpFileSize',$null);failures=$failures;
 pending=$pending;action=$action; fingerprint=$hash; undo=[bool]($backup -and $backup.GetValue('After') -ceq $hash);
} | ConvertTo-Json -Compress -Depth 5
