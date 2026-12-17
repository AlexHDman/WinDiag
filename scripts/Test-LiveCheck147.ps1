# Synthetic protocol tests only. No servicing command is executed.
$ErrorActionPreference='Stop'
$t=$null
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../embedded/EXPC-Diagnostic/EXPC-Diagnostic.ps1'),[ref]$t,[ref]$errors)
if($errors){throw $errors[0]}
$func=$ast.Find({param($a)$a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq 'Get-LatestPercentFromText'},$true)
. ([scriptblock]::Create($func.Extent.Text))
$source=$ast.Find({param($a)$a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq 'Invoke-NativeWithProgress'},$true).Extent.Text
$a=$source.IndexOf('$streamState=@{')
$b=$source.IndexOf('    try {',$a)
if($a -lt 0 -or $b -lt $a){throw 'Stream handler not found'}
$emit=[scriptblock]::Create($source.Substring($a,$b-$a))
$old=[Console]::Out
try {
  foreach ($Label in 'SFC /verifyonly','DISM /ScanHealth','CHKDSK C: /scan'){
    $Chkdsk=$Label.StartsWith('CHKDSK')
    $capture=[IO.StringWriter]::new()
    [Console]::SetOut($capture)
    . $emit
    $exitCode=$null
    & $emitFrame 'start' '' $false
    & $emitFrame 'start' '' $false
    $text="start"+[Environment]::NewLine+'Stage 1: 37,5%'
    if($Chkdsk){$text+=' Total: 7%'}
    & $emitFrame $text '' $false
    $text+=[Environment]::NewLine+'Stage 2: 0.5%'
    & $emitFrame $text '' $false
    $exitCode=7
    & $emitFrame $text 'warning' $true
    $list=@($capture.ToString() -split '\r?\n'|Where-Object {$_}|ForEach-Object {if(!$_.StartsWith('WSD_A9|')){throw 'wire'};$_.Substring(7)|ConvertFrom-Json})
    if($list.Count -ne 4 -or $null -ne $list[0].pct -or $list[1].pct -ne 37.5 -or $list[2].pct -ne 0.5 -or ($Chkdsk -and $list[2].phase -ne 2) -or !$list[3].end -or $list[3].code -ne 7 -or $list[3].err -ne 'warning' -or ($list.out -join '') -cne $text){throw "$Label invalid delta: $capture"}
    $old.WriteLine("PASS $Label")
  }
}finally{[Console]::SetOut($old)}