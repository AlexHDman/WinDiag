# Real process plumbing test; executable is a self-created, harmless fixture.
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$Evidence=Join-Path $root ('target/repair-native-mock/'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($Evidence)
$exe=Join-Path $Evidence 'native-fixture.exe'
$code='using System; using System.Text; class Fixture {static int Main(){Console.OutputEncoding=new UTF8Encoding(false);Console.WriteLine("stdout доказательство");Console.WriteLine("37.5%");System.Threading.Thread.Sleep(1000);Console.Error.WriteLine("stderr fixture");return 7;}}'
Add-Type -TypeDefinition $code -OutputAssembly $exe -OutputType ConsoleApplication
$t=$null;$e=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'embedded/WinStateDiag/RepairCenter.ps1'),[ref]$t,[ref]$e)
foreach($name in @('Decode-NativeBytes','Write-RepairProgress','Read-RepairTail','Read-RepairStream','New-RepairStream','Get-RepairWatchState','Find-SchedulePrompt','Test-ScheduledAck','Native')){
 $f=$ast.Find({param($a)$a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $name},$true)
 $source=$f.Extent.Text.Replace("Join-Path ([Environment]::GetFolderPath('System')) `$Name",'$Name')
 . ([scriptblock]::Create($source))
}
$r=Native $exe @()
if($r.ExitCode -ne 7 -or !$r.Output.Contains('stdout доказательство') -or !$r.Output.Contains('stderr fixture')){throw 'Native mock result mismatch'}
$logs=@(Get-ChildItem -LiteralPath $Evidence -Filter '*.log' -File)
if($logs.Count -ne 2){throw 'Raw stdout/stderr not retained'}
if((Decode-NativeBytes ([Text.Encoding]::Unicode.GetBytes('Стабильный результат'))) -ne 'Стабильный результат'){throw 'UTF16 decode'}
$ru='Защита ресурсов Windows';if((Decode-NativeBytes ([Text.Encoding]::GetEncoding(866).GetBytes($ru))) -ne $ru){throw 'OEM decode'}
'PASS native process fixture: launch, exit7, UTF8/UTF16/OEM, stdout+stderr durable logs; real repair NOT RUN'
$cleanRu='Windows проверила файловую систему и не обнаружила проблем.'
$oldCulture=[Globalization.CultureInfo]::CurrentCulture
try {
 foreach($culture in @('ru-RU','en-US')){
  [Globalization.CultureInfo]::CurrentCulture=[Globalization.CultureInfo]::GetCultureInfo($culture)
  foreach($page in @(1251,866)){
   $bytes=[Text.Encoding]::GetEncoding($page).GetBytes($cleanRu)
   if((Decode-NativeBytes $bytes) -ne $cleanRu){throw "CHKDSK $page in $culture"}
  }
 }
} finally {[Globalization.CultureInfo]::CurrentCulture=$oldCulture}
'PASS localized CHKDSK ANSI/OEM under RU and EN cultures'

if((Find-SchedulePrompt 'Would you like to schedule this volume to be checked the next time the system restarts? (Y/N)') -ne 89){throw 'Exact schedule confirmation'}
if($null -ne (Find-SchedulePrompt 'Would you like to force a dismount on this volume? (Y/N)')){throw 'Dismount must not be authorized'}
$fake=Join-Path $Evidence 'chkdsk-prompt-fixture.exe'
Add-Type -TypeDefinition 'using System; class Prompt { static int Main() { Console.Write("Would you like to schedule this volume to be checked the next time the system restarts? (Y/N)"); Console.Out.Flush(); string answer=Console.ReadLine(); if(answer!="Y") return 3; Console.WriteLine("\nThis volume will be checked the next time the system restarts."); return 0; } }' -OutputAssembly $fake -OutputType ConsoleApplication
$token=@{Drive='T:';VolumeSerialNumber='SYNTHETIC';BootUtc='2026-11-21T01:00:00Z';RequestedUtc='2026-11-22T01:00:00Z';AfterRecordId=200}
$mock=Native $fake @() $token
if(!$mock.Scheduled -or $mock.ExitCode -ne 0 -or !(Test-Path -LiteralPath (Join-Path $Evidence 'schedule-request.json'))){throw 'Prompt runner did not record and observe the accepted synthetic schedule'}
'PASS native scheduling fixture and actual reported progress 37.5%; no real CHKDSK'

foreach($cp in 65001,1200,1251,866){
 $msg="Проверка системы"+$(if($cp -in 65001,1200){[char]::ConvertFromUtf32(0x1F600)}else{''})
 $stream=New-RepairStream
 $raw=[Text.Encoding]::GetEncoding($cp).GetBytes("$msg"+[char]13+"[=== 97,9% ====]"+[char]13+[char]10+"97.9%"+[char]10+"$msg")
 $testPath=Join-Path $Evidence "stream$cp.bin"
 $fs=[IO.File]::Open($testPath,'CreateNew','Write','Read')
 try{foreach($byte in $raw){$fs.WriteByte($byte);$fs.Flush();Read-RepairStream $stream $testPath $false}}finally{$fs.Dispose()}
 Read-RepairStream $stream $testPath $true
 if($stream.Percent -ne 97.9 -or ($stream.Lines.ToArray() -join '|') -ne "$msg|$msg"){throw "stream $cp failed $($stream.Lines) $($stream.Percent)"}
}
foreach($test in @(@(0,$true,$false,'ACTIVE'),@(301,$true,$false,'SILENT'),@(1300,$true,$false,'EXTENDED_WAIT'),@(1801,$true,$false,'TIMEOUT'),@(1900,$false,$false,'EXITED'),@(55,$true,$true,'CANCEL_PENDING'))){
 if((Get-RepairWatchState 'SCAN_HEALTH' $test[0] $test[1] $test[2]).State -ne $test[3]){throw "wrong state $test"}
}
'PASS stream and supervised timeout scenarios'
