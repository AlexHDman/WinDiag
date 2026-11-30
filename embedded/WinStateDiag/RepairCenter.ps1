# Only the compiled operation allowlist is executable. Inventory reads registration without invoking the Installer provider.
$ErrorActionPreference='Stop'
function Initialize-ThumbnailCleaner {
 if(!('WinDiagThumbnailCleanup' -as [type])){Add-Type -TypeDefinition ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('__THUMBNAIL_B64__'))) -ErrorAction Stop}
}
function Thumbnail-Root {Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Microsoft\Windows\Explorer'}
function Inspect-Installer([string]$Path) {
 if(![IO.Path]::IsPathRooted($Path) -or [IO.Path]::GetExtension($Path) -ne '.msi' -or $Path.Contains('"')){throw 'Нужен полный путь к MSI-пакету'}
 $signature=Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
 if($signature.Status -ne 'Valid'){throw 'Подпись MSI недействительна или отсутствует; запуск запрещён'}
 $hash=(Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
 $installer=New-Object -ComObject WindowsInstaller.Installer
 $db=$null
 try {
  $db=$installer.OpenDatabase($Path,0)
  $result=@{Path=$Path;Hash=$hash;SignaturePublisher=$signature.SignerCertificate.Subject}
  foreach($property in @('ProductName','Manufacturer','ProductVersion','ProductCode')){
   $view=$null;$record=$null
   try {
    $bt=[char]96;$quote=[char]39
    $query='SELECT '+$bt+'Value'+$bt+' FROM '+$bt+'Property'+$bt+' WHERE '+$bt+'Property'+$bt+' = '+$quote+$property+$quote
    $view=$db.OpenView($query);$view.Execute();$record=$view.Fetch()
    $result[$property]=if($record){$record.StringData(1)}else{''}
   }finally{if($record){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($record)};if($view){$view.Close();[void][Runtime.InteropServices.Marshal]::ReleaseComObject($view)}}
  }
  [pscustomobject]@{Path=$Path;Hash=$hash;ProductCode=$result.ProductCode;Name=$result.ProductName;Publisher=$result.Manufacturer;Version=$result.ProductVersion;SignaturePublisher=$result.SignaturePublisher}
 }finally{if($db){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($db)};[void][Runtime.InteropServices.Marshal]::ReleaseComObject($installer)}
}
function Inventory-Programs {
 $list=New-Object Collections.Generic.List[object]
 foreach($context in @(@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','Machine64'),@('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall','Machine32'),@('HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','CurrentUser'))) {
  if(!(Test-Path -LiteralPath $context[0])){continue}
  foreach($key in Get-ChildItem -LiteralPath $context[0] -ErrorAction Stop){
   $v=Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction Stop
   if(!$v.DisplayName){continue}
   $guid=if($key.PSChildName -match '^\{[A-Fa-f0-9-]{36}\}$' -and $v.WindowsInstaller -eq 1){$key.PSChildName}else{''}
   $list.Add([pscustomobject]@{Name=[string]$v.DisplayName;Publisher=[string]$v.Publisher;Version=[string]$v.DisplayVersion;Context=$context[1];ProductCode=$guid;Key=$key.PSPath})
  }
 }
 @($list.ToArray())
}
function Test-RepairAdministrator { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
function Assert-ServicingIdle([bool]$WindowsInstallerOwnsItsLock=$false) {
 $names=@('TiWorker','dism','sfc','MoUsoCoreWorker')
 if(!$WindowsInstallerOwnsItsLock){$names+='msiexec'}
 if(Get-Process -Name $names -ErrorAction SilentlyContinue){throw 'Установщик или обслуживание Windows уже выполняется'}
 foreach($p in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')){if(Test-Path -LiteralPath $p){throw 'Windows ожидает перезагрузку: сначала заверши её вручную'}}
}
function Decode-NativeBytes([byte[]]$Bytes){
 if($Bytes.Length -ge 2 -and $Bytes[0] -eq 255 -and $Bytes[1] -eq 254){return [Text.Encoding]::Unicode.GetString($Bytes).TrimStart([char]0xFEFF)}
 if($Bytes.Length -ge 2 -and $Bytes[0] -eq 254 -and $Bytes[1] -eq 255){return [Text.Encoding]::BigEndianUnicode.GetString($Bytes).TrimStart([char]0xFEFF)}
 $sample=[Math]::Min($Bytes.Length,512);$odd=0
 for($i=1;$i -lt $sample;$i+=2){if($Bytes[$i] -le 4){$odd++}}
 if($sample -gt 16 -and $odd -gt $sample/4){return [Text.Encoding]::Unicode.GetString($Bytes)}
 try{$utf8=New-Object Text.UTF8Encoding($false,$true);return $utf8.GetString($Bytes).TrimStart([char]0xFEFF)}catch{return [Text.Encoding]::GetEncoding((Get-Culture).TextInfo.OEMCodePage).GetString($Bytes)}
}
# Results observed by these helpers are scoped to the selected object and action.
function Write-RepairProgress([string]$Phase, $Percent=$null) {
 [Console]::WriteLine('WSD_REPAIR_PROGRESS '+(@{Phase=$Phase;Percent=$Percent}|ConvertTo-Json -Compress))
}
function Read-RepairTail([string]$Path) {
 $f=[IO.File]::Open($Path,'Open','Read','ReadWrite')
 try {
  $count=[int][Math]::Min(65536,$f.Length)
  $offset=$f.Length-$count
  if($offset % 2){$offset--; $count++}
  $f.Position=$offset
  $b=New-Object byte[] $count
  $n=$f.Read($b,0,$count)
  if($n -gt 0){Decode-NativeBytes $b[0..($n-1)]}else{""}
 } finally {$f.Dispose()}
}
function Find-SchedulePrompt([string]$Text) {
 $line=($Text -replace '\s+',' ').Trim()
 # Only this question gets an answer. A request to dismount never does.
 if($line -match '(?is)(schedule.{0,150}(?:next time|restart|reboot).{0,70})\s*(\([YN]/[YN]\)|\[[YN]/[YN]\])\??$'){return [byte]0x59}
 if($line -match '(?is)(?:провер.{0,180}(?:следующ.{0,40}загруз|перезагруз).{0,80})\s*(\(Д/Н\)|\[Д/Н\])\??$'){return [Text.Encoding]::GetEncoding((Get-Culture).TextInfo.OEMCodePage).GetBytes('Д')[0]}
 if($line -match '(?is)(?:провер.{0,180}(?:следующ.{0,40}загруз|перезагруз).{0,80})\s*(\(Y/N\)|\[Y/N\])\??$'){return [byte]0x59}
 $null
}
function Test-ScheduledAck([string]$Text) {
 $Text -match '(?i)(will be checked the next time|will be scheduled to run at the next|проверка (?:будет |этого тома )?выполнена при следующ|будет проверен[ао]? при следующ|проверка.{0,60}при следующ.{0,35}загруз.{0,40}запланирован)'
}
function Get-RepairVolumes {
 @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -OperationTimeoutSec 15 -ErrorAction Stop | ForEach-Object {
  [pscustomobject]@{Drive=$_.DeviceID;FileSystem=$_.FileSystem;Size=[string]$_.Size;Free=[string]$_.FreeSpace;Label=$_.VolumeName;VolumeSerialNumber=[string]$_.VolumeSerialNumber}
 })
}
function Get-CleanupFootprint([string]$Path) {
 $bytes=[long]0;$count=0;$skipped=0;$seen=0
 $pending=[Collections.Generic.Queue[string]]::new()
 $timer=[Diagnostics.Stopwatch]::StartNew()
 try {$entry=Get-Item -LiteralPath $Path -Force -ErrorAction Stop} catch {
  if($_.CategoryInfo.Category -eq 'ObjectNotFound'){return @{Status='NOT_PRESENT';Bytes='0';Path=$Path;Skipped=0}}
  return @{Status='UNKNOWN';Bytes='';Path=$Path;Skipped=1;Error=$_.Exception.Message}
 }
 if(!$entry.PSIsContainer -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)){return @{Status='UNKNOWN';Bytes='';Path=$Path;Skipped=1;Error='Unexpected item or reparse point'}}
 $pending.Enqueue($Path)
 while($pending.Count -and $seen -lt 120000 -and $timer.Elapsed.TotalSeconds -lt 8) {
  try {
   foreach($f in Get-ChildItem -LiteralPath ($pending.Dequeue()) -Force -ErrorAction Stop) {
    $seen++
    if($seen -gt 120000 -or $timer.Elapsed.TotalSeconds -ge 8){$skipped++;break}
    if($f.Attributes -band [IO.FileAttributes]::ReparsePoint){$skipped++;continue}
    if($f.PSIsContainer){$pending.Enqueue($f.FullName)}else{$bytes+=$f.Length;$count++}
   }
  }catch{$skipped++}
 }
 $skipped+=$pending.Count
 @{Status=if($skipped){'PARTIAL'}else{'OBSERVED'};Bytes=[string]$bytes;Path=$Path;Skipped=$skipped;Files=$count}
}
function Get-RepairFreeSpace {
 $v=[IO.DriveInfo]::new($env:SystemDrive+'\')
 [string]$v.AvailableFreeSpace
}
function Compare-FreeSpace([string]$Before,[string]$After) {
 if($Before -match '^\d+$' -and $After -match '^\d+$'){[string](([long]$After)-([long]$Before))}else{''}
}
function Get-PreviousWindows {
 $path=Join-Path ($env:SystemDrive+'\') 'Windows.old'
 $data=Get-CleanupFootprint $path
 try{$data.FreeBytes=Get-RepairFreeSpace}catch{$data.FreeBytes='';$data.FreeSpaceError=$_.Exception.Message}
 $data
}
function Get-UpdateLocal {
 $errors=[Collections.Generic.List[string]]::new()
 $services=@(foreach($name in @('wuauserv','bits','cryptsvc','UsoSvc')){
  try {$svc=Get-Service -Name $name -ErrorAction Stop;[pscustomobject]@{Name=$name;State=[string]$svc.Status}}
  catch {$errors.Add($name+': '+$_.Exception.Message);[pscustomobject]@{Name=$name;State='UNKNOWN'}}
 })
 $last=$null
 try{$last=Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-WindowsUpdateClient/Operational';Level=2;StartTime=(Get-Date).AddDays(-30)} -MaxEvents 1 -ErrorAction Stop | Select-Object -First 1 @{n='TimeCreated';e={$_.TimeCreated.ToString('o')}},Id,Message}
 catch{if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){$errors.Add('Windows Update: '+$_.Exception.Message)}}
 $cache=Get-CleanupFootprint (Join-Path $env:windir 'SoftwareDistribution\Download')
 @{Status=if($errors.Count -or $cache.Status -in @('UNKNOWN','PARTIAL')){'LOCAL_PARTIAL'}else{'LOCAL_CHECKED'};Services=$services;LastError=$last;Cache=$cache;LocalErrors=@($errors.ToArray());SearchStatus='NOT_RUN'}
}
function Search-RepairUpdates {
 $session=New-Object -ComObject Microsoft.Update.Session
 $searcher=$null;$reply=$null
 try {
  $searcher=$session.CreateUpdateSearcher()
  $searcher.Online=$true
  $reply=$searcher.Search("IsInstalled=0 and IsHidden=0")
  @{SearchStatus=switch([int]$reply.ResultCode){2{'SUCCEEDED'}3{'PARTIAL'}5{'CANCELLED'}default{'FAILED'}};SearchResultCode=[int]$reply.ResultCode;AvailableCount=[int]$reply.Updates.Count}
 }finally{
  foreach($obj in @($reply,$searcher,$session)){if($obj -and [Runtime.InteropServices.Marshal]::IsComObject($obj)){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($obj)}}
 }
}
function Assert-UpdateIdle {
 $session=New-Object -ComObject Microsoft.Update.Session
 $installer=$null
 try{
  $installer=$session.CreateUpdateInstaller()
  if($installer.IsBusy){throw 'Windows Update сообщает об установке или удалении обновлений; обслуживание кэша запрещено'}
 }finally{
  foreach($obj in @($installer,$session)){if($obj -and [Runtime.InteropServices.Marshal]::IsComObject($obj)){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($obj)}}
 }
}
function Get-RepairBootUtc {
 $boot=(Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 10 -ErrorAction Stop).LastBootUpTime
 if(!$boot){throw 'Не удалось установить время загрузки Windows'}
 ([datetime]$boot).ToUniversalTime()
}
function Get-DiskScheduleScope($Volume) {
 if(!$Volume.VolumeSerialNumber){throw 'Не установлен серийный номер тома; планирование запрещено'}
 $last=@(Get-WinEvent -LogName Application -MaxEvents 1 -ErrorAction Stop)
 if($last.Count -ne 1 -or !$last[0].RecordId){throw 'Не удалось определить исходную позицию журнала Application'}
 @{Drive=$Volume.DeviceID;VolumeSerialNumber=[string]$Volume.VolumeSerialNumber;BootUtc=(Get-RepairBootUtc).ToString('o');AfterRecordId=[long]$last[0].RecordId;RequestedUtc=[datetime]::UtcNow.ToString('o')}
}
function Read-ScheduledDiskResult($expected) {
 if(!$expected -or $expected.Drive -notmatch '^[A-Z]:$' -or !$expected.VolumeSerialNumber -or !$expected.AfterRecordId){throw 'Отсутствует привязка операции CHKDSK'}
 $boot=Get-RepairBootUtc
 $previous=[datetimeoffset]::Parse([string]$expected.BootUtc).UtcDateTime
 $requested=[datetimeoffset]::Parse([string]$expected.RequestedUtc).UtcDateTime
 if($boot -le $previous){return @{Status='SCHEDULED';Detail='Windows ещё не перезагружалась';Drive=$expected.Drive}}
 $vol=Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='"+$expected.Drive+"'") -OperationTimeoutSec 10 -ErrorAction Stop
 if(!$vol -or [string]$vol.VolumeSerialNumber -ne [string]$expected.VolumeSerialNumber){return @{Status='SCHEDULE_UNVERIFIED';Detail='Том изменился или недоступен';Drive=$expected.Drive}}
 $events=@()
 try{$events=@(Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='Microsoft-Windows-Wininit';Id=1001;StartTime=$requested.ToLocalTime()} -MaxEvents 128 -ErrorAction Stop)}
 catch {if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw}}
 $drive=[regex]::Escape([string]$expected.Drive)
 $drivePattern='(?im)^\s*(?:Checking (?:the )?file system on|Проверка файловой системы на(?: томе| диске)?)\s+'+$drive+'(?:\s|$)'
 $hits=@($events | Where-Object {$_.RecordId -gt [long]$expected.AfterRecordId -and $_.TimeCreated.ToUniversalTime() -ge $requested -and $_.Message -match $drivePattern})
 if($hits.Count -ne 1){return @{Status='SCHEDULE_UNVERIFIED';Detail='После загрузки не найдено единственное событие Wininit 1001 для этого тома';Drive=$expected.Drive;Matches=$hits.Count}}
 $hit=$hits[0]
 @{Status='BOOT_CHECK_OBSERVED';Drive=$expected.Drive;EventRecordId=$hit.RecordId;EventTime=$hit.TimeCreated.ToString('o');Output=$hit.Message;VolumeSerialNumber=$expected.VolumeSerialNumber}
}
function Inspect-ProductCache([string]$ProductCode) {
 $installer=New-Object -ComObject WindowsInstaller.Installer
 $db=$null;$view=$null;$record=$null
 try {
  $path=[string]$installer.ProductInfo($ProductCode,'LocalPackage')
  $root=[IO.Path]::GetFullPath((Join-Path $env:windir 'Installer'))
  if(!$path -or ![IO.Path]::IsPathRooted($path) -or [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($path)) -ine $root -or [IO.Path]::GetExtension($path) -ine '.msi'){throw 'Подтверждённый локальный MSI-кэш этой регистрации недоступен'}
  foreach($p in @($env:windir,$root,$path)){
   $item=Get-Item -Force -LiteralPath $p -ErrorAction Stop
   if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Подмена пути к MSI-кэшу'}
  }
  $db=$installer.OpenDatabase($path,0)
  $bt=[char]96;$quote=[char]39
  $view=$db.OpenView('SELECT '+$bt+'Value'+$bt+' FROM '+$bt+'Property'+$bt+' WHERE '+$bt+'Property'+$bt+' = '+$quote+'ProductCode'+$quote)
  $view.Execute();$record=$view.Fetch()
  if(!$record -or $record.StringData(1) -ine $ProductCode){throw 'ProductCode пакета не совпадает с регистрацией'}
  @{Path=$path;ProductCode=$ProductCode;Hash=(Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash;Status='IDENTITY_VERIFIED'}
 } finally {
  if($view){$view.Close()}
  foreach($obj in @($record,$view,$db,$installer)){if($obj){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($obj)}}
 }
}
function Is-BootRepairPending([string]$Drive,[string]$Serial) {
 if(!$HistoryRoot -or !(Test-Path -LiteralPath $HistoryRoot -PathType Container)){return $false}
 $boot=(Get-RepairBootUtc).ToString('o')
 foreach($dir in Get-ChildItem -Directory -LiteralPath $HistoryRoot -ErrorAction Stop) {
  if($dir.Attributes -band [IO.FileAttributes]::ReparsePoint){continue}
  $path=Join-Path $dir.FullName 'schedule-request.json'
  if(!(Test-Path -LiteralPath $path -PathType Leaf)){continue}
  $f=Get-Item -LiteralPath $path -ErrorAction Stop
  if($f.Length -gt 16384 -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)){continue}
  $p=Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
  if($p.Drive -ieq $Drive -and $p.VolumeSerialNumber -ieq $Serial -and $p.BootUtc -eq $boot){return $true}
 }
 $false
}
function Native([string]$Name,[string[]]$Arguments,$Schedule=$null){
 $p=New-Object Diagnostics.Process
 $p.StartInfo.FileName=Join-Path ([Environment]::GetFolderPath('System')) $Name
 $p.StartInfo.Arguments=$Arguments -join ' '
 $p.StartInfo.UseShellExecute=$false;$p.StartInfo.CreateNoWindow=$true
 $p.StartInfo.RedirectStandardOutput=$true;$p.StartInfo.RedirectStandardError=$true;$p.StartInfo.RedirectStandardInput=$true
 $stage=[IO.Path]::GetFileNameWithoutExtension($Name)+'-'+[guid]::NewGuid().ToString('N')
 $outPath=Join-Path $Evidence ($stage+'-stdout.log');$errPath=Join-Path $Evidence ($stage+'-stderr.log')
 $outFile=[IO.FileStream]::new($outPath,'CreateNew','Write','Read',1,$true);$errFile=$null
 try {
  $errFile=[IO.FileStream]::new($errPath,'CreateNew','Write','Read',1,$true)
  if(!$p.Start()){throw 'Процесс не запущен'}
  $answered=$false
  if(!$Schedule){$p.StandardInput.Close()}
  $outTask=$p.StandardOutput.BaseStream.CopyToAsync($outFile);$errTask=$p.StandardError.BaseStream.CopyToAsync($errFile)
  $lastPercent=$null;$phaseTimer=[Diagnostics.Stopwatch]::StartNew()
  while(!$p.WaitForExit(350)){
   if($outFile.Length -gt 0){
    $tail=Read-RepairTail $outPath
    if($Schedule -and !$answered){
     $answer=Find-SchedulePrompt $tail
     if($null -ne $answer){
      # Persist the exact boot/volume identity before answering the Windows prompt.
      $pendingPath=Join-Path $Evidence 'schedule-request.json'
      [IO.File]::WriteAllText($pendingPath,($Schedule|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
      $p.StandardInput.BaseStream.Write([byte[]]@($answer,13,10),0,3)
      $p.StandardInput.BaseStream.Flush();$p.StandardInput.Close();$answered=$true
     } elseif($tail -match '(?i)(force a dismount|принудительно отключить|размонтировать).{0,140}(?:\([YNДН]/[YNДН]\)|\[[YNДН]/[YNДН]\])'){
      $p.StandardInput.Close();$answered=$true
     }
    }
    $hits=[regex]::Matches($tail,'(?<!\d)(\d{1,3}(?:[.,]\d+)?)\s*%')
    if($hits.Count){
     $n=[double]::Parse($hits[$hits.Count-1].Groups[1].Value.Replace(',','.'),[Globalization.CultureInfo]::InvariantCulture)
     if($n -ge 0 -and $n -le 100 -and $n -ne $lastPercent){Write-RepairProgress 'TOOL' $n;$lastPercent=$n}
    }
   }
   if($Schedule -and !$answered -and $phaseTimer.Elapsed.TotalSeconds -ge 90){
    # An unrecognized prompt gets EOF, never blind consent or termination.
    $p.StandardInput.Close();$answered=$true
   }
  }
  [Threading.Tasks.Task]::WaitAll(@($outTask,$errTask))
  $outFile.Flush($true);$errFile.Flush($true);$code=$p.ExitCode
 } finally {$outFile.Dispose();if($errFile){$errFile.Dispose()};$p.Dispose()}
 # Raw streams are durable evidence. The UI/JSON receives a bounded readable excerpt.
 $text=''
 foreach($file in @($outPath,$errPath)){
  $stream=[IO.File]::Open($file,'Open','Read','ReadWrite')
  try {
   $length=[int][Math]::Min(1048576,$stream.Length);$bytes=New-Object byte[] $length
   if($stream.Length -le 1048576){[void]$stream.Read($bytes,0,$length)}else{
    [void]$stream.Read($bytes,0,524288);[void]$stream.Seek(-524288,'End');[void]$stream.Read($bytes,524288,524288)
   }
   $text+=(Decode-NativeBytes $bytes)+"`n"
  }finally{$stream.Dispose()}
 }

 [pscustomobject]@{ExitCode=$code;Output=$text;RebootRequired=($code -in @(3010,1641));SchedulePrompt=($null -ne (Find-SchedulePrompt $text));Scheduled=($Schedule -and (Test-ScheduledAck $text))}
}
try {
 if($Operation -notin @('Analyze','AnalyzeProduct','AnalyzeInstaller','MsiInstall','UpdateCache','CheckVolume','RepairVolume','ScheduleVolume','ProbeScheduled','VolumeInventory','MsiRepair','MsiRemove','ComponentAnalysis','ComponentCleanup','ComponentResetBase','ThumbnailCleanup','CheckSfc','CheckDism','UpdateCheck','UpdateSearch','PreviousAnalysis','PreviousWindowsCleanup','VerifyPreviousWindows')){throw 'Неизвестная операция'}
 $mutating=$Operation -in @('MsiInstall','UpdateCache','RepairVolume','ScheduleVolume','MsiRepair','MsiRemove','ComponentCleanup','ComponentResetBase','ThumbnailCleanup')
 # Inventory/history require no servicing lock, while commands and checks share it.
 $lease=$null
 if($Operation -notin @('VolumeInventory','ProbeScheduled','PreviousAnalysis','PreviousWindowsCleanup','VerifyPreviousWindows')){
  $lease=New-Object Threading.Mutex($false,'Global\EXPC.WinStateDiag.Servicing')
  if(!$lease.WaitOne(0)){$lease.Dispose();throw 'Другой исполнитель Repair уже работает'}
 }
 try {
  if($mutating){
   if(!(Test-RepairAdministrator)){throw 'Нужен запуск WinDiag с правами администратора через штатный UAC'}
   Assert-ServicingIdle ($Operation -in @("MsiInstall","MsiRemove","MsiRepair"))
  }
  $expected=if($ExpectedJSON){$ExpectedJSON|ConvertFrom-Json}else{$null}
  $result=$null
  Write-RepairProgress 'COLLECT'
  switch($Operation){
   'VolumeInventory' {
    $os=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 10 -ErrorAction Stop
    $result=@{Status='VOLUMES_READY';Volumes=@(Get-RepairVolumes);Workstation=([int]$os.ProductType -eq 1);Build=[int]$os.BuildNumber}
   }
   {$_ -in @('CheckSfc','CheckDism')} {
    Write-RepairProgress 'TOOL'
    $r=if($Operation -eq 'CheckSfc'){Native 'sfc.exe' @('/verifyonly')}else{Native 'dism.exe' @('/Online','/Cleanup-Image','/ScanHealth')}
    $result=@{Status='SYSTEM_CHECK';Execution=$r}
   }
   {$_ -in @('UpdateCheck','UpdateSearch')} {
    $result=Get-UpdateLocal
    if($Operation -eq 'UpdateSearch'){
     $result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $Evidence 'update-local.json') -Encoding UTF8
     Write-RepairProgress 'SEARCH'
     try{
      $search=Search-RepairUpdates
      foreach($key in $search.Keys){$result[$key]=$search[$key]}
      $result.Status=if($result.SearchStatus -eq 'SUCCEEDED' -and $result.Status -eq 'LOCAL_CHECKED'){'UPDATE_SEARCHED'}else{'PARTIAL'}
     }catch{$result.Status='PARTIAL';$result.SearchStatus='FAILED';$result.SearchError=$_.Exception.Message;$result.SearchHResult='0x{0:X8}' -f $_.Exception.HResult}
    }
   }
   {$_ -in @('PreviousAnalysis','PreviousWindowsCleanup','VerifyPreviousWindows')} {
    $actual=Get-PreviousWindows
    $result=@{Status=if($actual.Status -eq 'UNKNOWN'){'PARTIAL'}else{'PREVIOUS_ANALYZED'};Previous=$actual}
    if($Operation -eq 'PreviousWindowsCleanup'){
     if($actual.Status -notin @('OBSERVED','PARTIAL')){throw 'Windows.old отсутствует или проверить его не удалось'}
     $result.Status='AWAITING_WINDOWS_CLEANUP'
    }elseif($Operation -eq 'VerifyPreviousWindows'){
     if(!$expected -or !$expected.BeforePath -or $expected.BeforePath -ine $actual.Path){throw 'Нет сохранённой оценки этой операции Windows.old'}
     $result.Status=if($actual.Status -eq 'NOT_PRESENT'){'CLEANUP_VERIFIED'}else{'PARTIAL'}
     $result.BeforeBytes=[string]$expected.BeforeBytes
     $result.FreeSpaceDelta=Compare-FreeSpace ([string]$expected.BeforeFree) $actual.FreeBytes
    }
   }
   'ProbeScheduled' {$result=Read-ScheduledDiskResult $expected}
   'AnalyzeProduct' {
    if($Target -notmatch '^\{[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}\}$'){throw 'Некорректный ProductCode'}
    $products=@(Inventory-Programs | Where-Object {$_.ProductCode -eq $Target})
    if($products.Count -ne 1){throw 'Продукт не определён однозначно; повтори анализ'}
    $events=@();$eventError='';$limit=2000
    try {
     $all=@(Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='MsiInstaller';StartTime=(Get-Date).AddDays(-30)} -MaxEvents $limit -ErrorAction Stop)
     $events=@($all | Where-Object {($_.Properties | Where-Object {[string]$_.Value -eq $Target}).Count -gt 0 -or $_.Message -match [regex]::Escape($Target)} | Select-Object -First 50 TimeCreated,Id,LevelDisplayName,Message)
    }catch{if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){$eventError=$_.Exception.Message}}
    try{$package=Inspect-ProductCache $Target}catch{$package=@{Status='UNKNOWN';Error=$_.Exception.Message}}
    $result=@{Status=if($eventError -or $package.Status -ne 'IDENTITY_VERIFIED'){'PARTIAL'}else{'PRODUCT_ANALYZED'};Package=$package;Product=$products[0];Events=$events;EventReadError=$eventError;Notice='Проверены только события MsiInstaller с точным ProductCode: последние 30 дней, до 2000 событий, до 50 совпадений. Отсутствие событий не доказывает исправность. EXE/Store и сообщения без ProductCode не приписываются выбранному продукту.'}
   }
   'AnalyzeInstaller' {
    Initialize-ThumbnailCleaner;$held=[WinDiagThumbnailCleanup]::HoldPackage($Target)
    try{$file=Inspect-Installer $Target;$result=@{Status='INSTALLER_ANALYZED';Installer=$file;Notice='MSI открыт только для чтения. Установка не запускалась.'}}finally{$held.Dispose()}
   }
   'MsiInstall' {
    if(!$expected.Hash){throw 'Нет подтверждённого отпечатка пакета'}
    Initialize-ThumbnailCleaner;$held=[WinDiagThumbnailCleanup]::HoldPackage($Target)
    try {
     $file=Inspect-Installer $Target
     foreach($key in @('Hash','ProductCode','Name','Publisher','Version')){if([string]$file.$key -ne [string]$expected.$key){throw 'MSI-пакет изменился после анализа'}}
     $file | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $Evidence 'selected-installer.json') -Encoding UTF8
     $log=Join-Path $Evidence 'msi.log'
     $r=Native 'msiexec.exe' @('/i',('"'+$Target+'"'),'/qn','/norestart','/L*v',('"'+$log+'"'))
     $after=@(Inventory-Programs | Where-Object {$_.ProductCode -eq $file.ProductCode})
     $result=@{Status=if($r.ExitCode -eq 3010){'REBOOT_REQUIRED'}elseif($r.ExitCode -ne 0){'FAILED'}else{'COMPLETED_UNVERIFIED'};Installer=$file;Execution=$r;After=$after;Notice='Регистрация после установки сохранена. Работоспособность программы требует отдельной проверки.'}
    } finally {$held.Dispose()}
   }
   'Analyze' {
    $errors=New-Object Collections.Generic.List[string]
    $programs=@();$volumes=@();$updates=@();$services=@();$cleanup=@()
    try{$programs=@(Inventory-Programs)}catch{$errors.Add('Программы: '+$_.Exception.Message)}
    try{$volumes=@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop | ForEach-Object {[pscustomobject]@{Drive=$_.DeviceID;FileSystem=$_.FileSystem;Size=[string]$_.Size;Free=[string]$_.FreeSpace;Label=$_.VolumeName;VolumeSerialNumber=[string]$_.VolumeSerialNumber}})}catch{$errors.Add('Тома: '+$_.Exception.Message)}
    try{$updates=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-WindowsUpdateClient/Operational';Level=2;StartTime=(Get-Date).AddDays(-30)} -MaxEvents 50 -ErrorAction Stop | Select-Object TimeCreated,Id,Message)}catch{if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){$errors.Add('Windows Update: '+$_.Exception.Message)}}
    try{$services=@(Get-Service -Name wuauserv,bits,cryptsvc,msiserver -ErrorAction Stop | Select-Object Name,@{n='State';e={$_.Status.ToString()}})}catch{$errors.Add('Службы: '+$_.Exception.Message)}
    foreach($category in @(@('Временные файлы пользователя',$env:TEMP,'SAFE'),@('Временные файлы Windows',(Join-Path $env:windir 'Temp'),'ADVANCED'),@('WER',(Join-Path $env:ProgramData 'Microsoft\Windows\WER'),'ADVANCED'),@('Windows.old',(Join-Path $env:SystemDrive 'Windows.old'),'EXPERT'),@('Кэш приложений Direct3D',(Join-Path $env:LOCALAPPDATA 'D3DSCache'),'SAFE'),@('Кэш браузера Chrome (Default)',(Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data\Default\Cache\Cache_Data'),'ADVANCED'),@('Кэш браузера Edge (Default)',(Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\User Data\Default\Cache\Cache_Data'),'ADVANCED'),@('Кэш разработчика pip',(Join-Path $env:LOCALAPPDATA 'pip\Cache'),'ADVANCED'),@('Кэш разработчика npm',(Join-Path $env:LOCALAPPDATA 'npm-cache\_cacache'),'ADVANCED'),@('Дампы Windows',(Join-Path $env:windir 'Minidump'),'EXPERT'),@('Корзина текущего пользователя',(Join-Path $env:SystemDrive ('$Recycle.Bin\'+[Security.Principal.WindowsIdentity]::GetCurrent().User.Value)),'ADVANCED'))){
     $bytes=[long]0;$count=0;$skipped=0;$root=$category[1];$seen=0;$present=$false
     if(Test-Path -LiteralPath $root){
      $present=$true
      $pending=New-Object Collections.Generic.Queue[string];$pending.Enqueue($root)
      while($pending.Count -and $seen -lt 10000){
       $folder=$pending.Dequeue();$seen++
       try{
        $a=Get-Item -LiteralPath $folder -Force -ErrorAction Stop
        if($a.Attributes -band [IO.FileAttributes]::ReparsePoint){$skipped++;continue}
        foreach($f in Get-ChildItem -LiteralPath $folder -Force -ErrorAction Stop){
         $seen++;if($seen -gt 10000){$skipped++;break}
         if($f.Attributes -band [IO.FileAttributes]::ReparsePoint){$skipped++;continue}
         if($f.PSIsContainer){$pending.Enqueue($f.FullName)}else{$bytes+=$f.Length;$count++}
        }
       }catch{$skipped++}
      }
      if($pending.Count){$skipped+=$pending.Count}
     }
     $cleanup+= [pscustomobject]@{Category=$category[0];Root=$root;Risk=$category[2];Status=if(!$present){'NOT_PRESENT'}elseif($skipped){'PARTIAL'}else{'ANALYZED'};Bytes=if(!$present){''}else{[string]$bytes};Objects=$count;Skipped=$skipped;DeletionSupported=$false;Reason='Анализ не разрешает удаление. Для этой категории требуется проверенный пообъектный план; пользовательские документы и текущие доказательства защищены.'}
    }
    $cacheFiles=@();$cacheSkipped=0
    try {
     Initialize-ThumbnailCleaner;$thumbRoot=Thumbnail-Root
     if(Test-Path -LiteralPath $thumbRoot){foreach($file in @(Get-ChildItem -LiteralPath $thumbRoot -Filter 'thumbcache_*.db' -File -ErrorAction Stop | Select-Object -First 128)){
      try{$cacheFiles+=[WinDiagThumbnailCleanup]::Inspect($thumbRoot,$file.FullName,'','',$false)}catch{$cacheSkipped++}
     }}
    }catch{$errors.Add('Эскизы: '+$_.Exception.Message)}
    $result=@{CacheFiles=$cacheFiles;CacheSkipped=$cacheSkipped;Status=if($errors.Count -or $cacheSkipped -gt 0 -or @($cleanup|Where-Object {$_.Skipped -gt 0}).Count){'PARTIAL'}else{'ANALYZED'};Programs=$programs;Volumes=$volumes;UpdateErrors=$updates;Services=$services;Cleanup=$cleanup;Errors=@($errors.ToArray());Computer=$env:COMPUTERNAME;CollectedAt=(Get-Date).ToString('o')}
   }
   {$_ -in @('CheckVolume','RepairVolume','ScheduleVolume')} {
    if($Target -notmatch '^[A-Z]:$'){throw 'Некорректный том'}
    $v=Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='"+$Target+"'") -OperationTimeoutSec 12 -ErrorAction Stop
    if(!$v -or $v.DriveType -ne 3 -or $v.FileSystem -ne 'NTFS' -or !$v.VolumeSerialNumber){throw 'Нужен доступный локальный NTFS-том с подтверждённым идентификатором'}
    if($expected -and $expected.VolumeSerialNumber -and [string]$expected.VolumeSerialNumber -ne [string]$v.VolumeSerialNumber){throw 'Том заменён после анализа; план устарел'}
    $args=@($Target)
    if($Operation -ne 'CheckVolume'){
     if(!$expected -or !$expected.VolumeSerialNumber){throw 'Нужна актуальная проверка этого тома перед ремонтом'}
     $args+= '/spotfix'
    }
    $schedule=$null
    if($Operation -eq 'ScheduleVolume'){
     if(Is-BootRepairPending $Target ([string]$v.VolumeSerialNumber)){throw 'Для этого тома уже записано планирование CHKDSK на текущей загрузке'}
     $schedule=Get-DiskScheduleScope $v
    }
    Write-RepairProgress 'TOOL'
    $r=Native 'chkdsk.exe' $args $schedule
    $verify=$null
    if($Operation -ne 'CheckVolume' -and $r.ExitCode -in @(0,1) -and !$r.SchedulePrompt -and !$r.Scheduled) {
     Write-RepairProgress 'VERIFY'
     $verify=Native 'chkdsk.exe' @($Target)
    }
    $status=if($r.Scheduled){'SCHEDULED'}elseif($r.SchedulePrompt){
     if($Operation -eq 'ScheduleVolume'){'SCHEDULE_UNVERIFIED'}else{'NEEDS_SCHEDULE'}
    }elseif($Operation -eq 'CheckVolume' -and $r.ExitCode -in @(0,1,2)){'CHECK_COMPLETED'}
    elseif($Operation -ne 'CheckVolume' -and $r.ExitCode -in @(0,1)){'COMPLETED_UNVERIFIED'}else{'FAILED'}
    $result=@{Status=$status;Before=$v | Select-Object DeviceID,VolumeSerialNumber,FileSystem;Repair=$r;Verification=$verify;Schedule=if($r.Scheduled){$schedule}else{$null}}
   }
   {$_ -in @('MsiRepair','MsiRemove')} {
    if($Target -notmatch '^\{[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}\}$'){throw 'Некорректный ProductCode'}
    $matches=@(Inventory-Programs | Where-Object {$_.ProductCode -eq $Target})
    if($matches.Count -ne 1){throw 'Продукт не определён однозначно; нужен новый анализ'}
    $before=$matches[0]
    if($expected){foreach($field in @('Name','Version','Publisher','Context')){if([string]$expected.$field -ne [string]$before.$field){throw 'Продукт изменился после анализа; план устарел'}}}
    $before | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $Evidence 'before-product.json') -Encoding UTF8
    $flag=if($Operation -eq 'MsiRemove'){'/x'}else{'/fomus'}
    $log=Join-Path $Evidence 'msi.log'
    $r=Native 'msiexec.exe' @($flag,$Target,'/qn','/norestart','/L*v',('"'+$log+'"'))
    $after=@(Inventory-Programs | Where-Object {$_.ProductCode -eq $Target})
    $status=if($r.ExitCode -eq 3010){'REBOOT_REQUIRED'}elseif($r.ExitCode -ne 0){'FAILED'}elseif($Operation -eq 'MsiRemove' -and $after.Count -eq 0){'REMOVAL_VERIFIED'}else{'COMPLETED_UNVERIFIED'}
    $result=@{Status=$status;Before=$before;After=$after;Execution=$r;Notice='Регистрация продукта не доказывает исправность его файлов. Intel определяется выбранным ProductCode; DriverStore не затрагивается.'}
   }
   'ThumbnailCleanup' {
    Initialize-ThumbnailCleaner;$thumbRoot=Thumbnail-Root
    $selected=@($expected)
    if(!$selected.Count -or $selected.Count -gt 128){throw 'Недопустимое количество объектов'}
    $selected | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $Evidence 'selected-files.json') -Encoding UTF8
    $drive=New-Object IO.DriveInfo([IO.Path]::GetPathRoot($thumbRoot));$freeBefore=$drive.AvailableFreeSpace
    $deleted=[long]0;$done=0;$skipped=New-Object Collections.Generic.List[string]
    foreach($file in $selected){try{
      $item=[WinDiagThumbnailCleanup]::Inspect($thumbRoot,[string]$file.Path,[string]$file.Hash,[string]$file.Identity,$true)
      if($item.Deleted){$deleted+=$item.Bytes;$done++}
     }catch{$skipped.Add([string]$file.Path+': '+$_.Exception.Message)}}
    $freeAfter=(New-Object IO.DriveInfo([IO.Path]::GetPathRoot($thumbRoot))).AvailableFreeSpace
    $result=@{Status=if($skipped.Count){'PARTIAL'}else{'CLEANUP_COMPLETED'};Selected=$selected.Count;Deleted=$done;ProcessedBytes=[string]$deleted;FreeSpaceDelta=[string]($freeAfter-$freeBefore);Skipped=@($skipped.ToArray());Notice='Обработанные размеры и изменение свободного места независимы; параллельные записи Windows влияют на свободное место.'}
   }
   'UpdateCache' {
    Assert-UpdateIdle
    $before=Get-UpdateLocal
    $before | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $Evidence 'before-update.json') -Encoding UTF8
    $states=@(Get-Service wuauserv,bits -ErrorAction Stop | Select-Object Name,Status)
    if($states.Count -ne 2 -or ($states | Where-Object {$_.Status -notin @('Running','Stopped')})){throw 'Служба отсутствует или находится в переходном состоянии'}
    $path=Join-Path $env:windir 'SoftwareDistribution\Download';$old=$path+'.WinDiag-'+[guid]::NewGuid().ToString('N')
    $restore=[Collections.Generic.List[string]]::new()
    $stopped=[Collections.Generic.List[string]]::new()
    $errorText='';$moved=$false
    if($before.Cache.Status -eq 'NOT_PRESENT'){$result=@{Status='NO_CACHE';Local=$before;ReclaimedBytes='0'};break}
    Write-RepairProgress 'TOOL'
    try {
     foreach($part in @($env:windir,(Split-Path $path),$path)){
      $i=Get-Item -LiteralPath $part -Force -ErrorAction Stop
      if(!$i.PSIsContainer -or ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Подмена пути к кэшу; операция запрещена'}
     }
     foreach($item in $states | Where-Object {$_.Status -eq 'Running'}){
      $stopped.Add($item.Name)
      Stop-Service -Name $item.Name -ErrorAction Stop;(Get-Service $item.Name).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
     }
     if(Get-Service wuauserv,bits | Where-Object {$_.Status -ne 'Stopped'}){throw 'Службы возобновили работу; кэш не перемещён'}
     Move-Item -LiteralPath $path -Destination $old -ErrorAction Stop
     $moved=$true
    } catch {$errorText=$_.Exception.Message}
    finally {
     Write-RepairProgress 'VERIFY'
     for($j=$stopped.Count-1;$j -ge 0;$j--){
      $name=$stopped[$j]
      try{Start-Service $name -ErrorAction Stop;(Get-Service $name).WaitForStatus('Running',[TimeSpan]::FromSeconds(30))}catch{$restore.Add($name+': '+$_.Exception.Message)}
     }
    }
    $after=Get-UpdateLocal
    $result=@{Status=if($restore.Count){'PARTIAL'}elseif(!$moved){'FAILED'}else{'CACHE_PRESERVED'};PreservedCache=if($moved){$old}else{''};BeforeCache=$before.Cache;Local=$after;ReclaimedBytes='0';Error=$errorText;RestoreErrors=@($restore.ToArray());SearchStatus='NOT_RUN'}
   }
   {$_ -in @('ComponentAnalysis','ComponentCleanup','ComponentResetBase')} {
    $cleanup=$Operation -ne 'ComponentAnalysis'
    $before=if($cleanup){try{Get-RepairFreeSpace}catch{''}}else{''}
    $args=@('/Online','/Cleanup-Image',$(if($cleanup){'/StartComponentCleanup'}else{'/AnalyzeComponentStore'}))
    if($Operation -eq 'ComponentResetBase'){$args+='/ResetBase'}
    Write-RepairProgress 'TOOL'
    $r=Native 'dism.exe' $args
    $verify=$null
    if($cleanup -and $r.ExitCode -eq 0){
     Write-RepairProgress 'VERIFY'
     $verify=Native 'dism.exe' @('/Online','/Cleanup-Image','/AnalyzeComponentStore')
    }
    $after=if($cleanup){try{Get-RepairFreeSpace}catch{''}}else{''}
    $result=@{Status=if($r.RebootRequired){'REBOOT_REQUIRED'}elseif($r.ExitCode -ne 0){'FAILED'}elseif(!$cleanup){'COMPONENT_ANALYZED'}elseif($verify.ExitCode -eq 0){'CLEANUP_COMPLETED'}else{'PARTIAL'};Execution=$r;Verification=$verify;FreeSpaceDelta=Compare-FreeSpace $before $after}
   }
  }
  'WSD_REPAIR_CENTER '+($result | ConvertTo-Json -Depth 10 -Compress)
 }finally{if($lease){try{$lease.ReleaseMutex()}finally{$lease.Dispose()}}}
}catch{
 'WSD_REPAIR_CENTER '+(@{Status='FAILED';Error=$_.Exception.Message}|ConvertTo-Json -Compress)
}
