# Private UTF-8 transport. Only explicit Send submits a complete block.
$ErrorActionPreference='Stop'
[Console]::InputEncoding=[Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$rs=[runspacefactory]::CreateRunspace()
$rs.Open()
function Reply($key,$value) {
 [Console]::WriteLine(('WDPS:'+$key+':'+([string]$value|ConvertTo-Json -Compress)))
 [Console]::Out.Flush()
}
function Prompt-State {
 Reply 'ready' ("PowerShell "+$PSVersionTable.PSVersion.ToString()+"  "+$rs.SessionStateProxy.Path.CurrentLocation.Path+">")
}
try {
 Prompt-State
 while ($null -ne ($line=[Console]::ReadLine())) {
  $job=$line|ConvertFrom-Json
  $ps=[powershell]::Create()
  try {
   $ps.Runspace=$rs
   if($job.complete){
    $null=$ps.AddScript('param($wdInputText) [System.Management.Automation.CommandCompletion]::CompleteInput($wdInputText,$wdInputText.Length,$null)', $true).AddArgument($job.text)
   }else{
    $null=$ps.AddScript([string]$job.text,$false)
    $ps.Commands.Commands[0].MergeMyResults([System.Management.Automation.Runspaces.PipelineResultTypes]::Error,[System.Management.Automation.Runspaces.PipelineResultTypes]::Output)
    $null=$ps.AddCommand('Out-String').AddParameter('Stream').AddParameter('Width',[int]$job.width)
   }
   $a=$ps.BeginInvoke()
   while(!$a.AsyncWaitHandle.WaitOne(50)){
    if([IO.File]::Exists($env:WSD_CONSOLE_CANCEL)){ $ps.Stop(); break }
   }
   $lines=$ps.EndInvoke($a)
   if($job.complete){
    $c=$lines[0]
    if($c.CompletionMatches.Count -eq 1){
     Reply 'edit' ($job.text.Substring(0,$c.ReplacementIndex)+$c.CompletionMatches[0].CompletionText)
    }elseif($c.CompletionMatches.Count -gt 1){
     Reply 'out' (($c.CompletionMatches|Select-Object -First 40 -ExpandProperty CompletionText) -join '  ')
    }
   }else{
    foreach($s in $lines){Reply 'out' $s}
    foreach($s in $ps.Streams.Information){Reply 'out' $s.MessageData}
    foreach($s in $ps.Streams.Warning){Reply 'out' $s.Message}
   }
  }catch{Reply 'out' $_.Exception.Message}
  finally{$ps.Dispose()}
  Prompt-State
 }
}finally{$rs.Dispose()}
