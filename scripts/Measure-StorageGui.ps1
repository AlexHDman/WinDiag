param([string]$TestBinary,[string]$Evidence,[int]$Seconds=1800)
$ErrorActionPreference='Stop'
Add-Type -TypeDefinition 'using System;using System.Runtime.InteropServices; public class Gdi149{[DllImport("user32.dll")] public static extern uint GetGuiResources(IntPtr hProcess, uint flags);}'
$env:WSD_149_SOAK=$Evidence
$env:WSD_149_SECS=$Seconds
$proc=Start-Process -FilePath $TestBinary -WindowStyle Hidden -ArgumentList @('--ignored','--nocapture','intellistorage_soak') -PassThru -RedirectStandardOutput "$Evidence.log" -RedirectStandardError "$Evidence.err"
$t=[Diagnostics.Stopwatch]::StartNew()
while(!$proc.HasExited){
 $proc.Refresh()
 $children=@(Get-CimInstance Win32_Process -Filter "ParentProcessID=$($proc.Id)" -ErrorAction SilentlyContinue)
 [PSCustomObject]@{seconds=[math]::Round($t.Elapsed.TotalSeconds,2);rss=$proc.WorkingSet64;private=$proc.PrivateMemorySize64;handles=$proc.HandleCount;threads=$proc.Threads.Count;gdi=[Gdi149]::GetGuiResources($proc.Handle,0);user=[Gdi149]::GetGuiResources($proc.Handle,1);cpu=$proc.CPU;children=$children.Count}|Export-Csv -LiteralPath "$Evidence.csv" -Append -NoTypeInformation
 [void]$proc.WaitForExit(15000)
}
Get-Content "$Evidence.log" -Tail 5
exit $proc.ExitCode