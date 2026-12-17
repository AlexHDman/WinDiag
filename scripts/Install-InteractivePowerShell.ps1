# Invoked only by an explicit Latest selection. Runs under the native system shell.
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
function Test-MicrosoftFile([string]$Path){
 $s=Get-AuthenticodeSignature -LiteralPath $Path
 $s.Status -eq 'Valid' -and $s.SignerCertificate.Subject -match '(?:^|, *)O=Microsoft Corporation(?:,|$)'
}
function Get-StableTag($Release){
 if($Release.draft -or $Release.prerelease -or $Release.tag_name -cnotmatch '^v(\d+\.\d+\.\d+)$'){throw 'INVALID_RELEASE'}
 [version]$Matches[1]
}
function Test-Cancel {
 if($env:WSD_PS_CANCEL -and [IO.File]::Exists($env:WSD_PS_CANCEL)){throw 'CANCELLED'}
}
function Select-CompatibleMsi($Releases,[string]$Arch,[version]$Ceiling){
 $matchesByVersion=foreach($item in $Releases){
  try{$v=Get-StableTag $item}catch{continue}
  if($v -le $Ceiling -and @($item.assets | Where-Object name -ceq "PowerShell-$v-win-$Arch.msi").Count -eq 1){
   [pscustomobject]@{Version=$v;Release=$item}
  }
 }
 $matchesByVersion | Sort-Object Version -Descending | Select-Object -First 1
}
function Send-State($Text){[Console]::WriteLine("WSD_PS $Text")}
$mutex=[Threading.Mutex]::new($false,'Local\EXPC_WinDiag_InteractiveShellUpdate')
$owns=$false;$folder=$null
try{
 try{$owns=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$owns=$true}
 if(!$owns){throw 'INSTALL_BUSY'}
 if(![Environment]::Is64BitOperatingSystem -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -or [Environment]::OSVersion.Version.Major -lt 10){throw 'UNSUPPORTED_OS'}
 Test-Cancel
 Send-State 'CHECK'
 $release=Invoke-RestMethod -Uri 'https://api.github.com/repos/PowerShell/PowerShell/releases/latest' -MaximumRedirection 0 -TimeoutSec 20 -UserAgent 'EXPC-WinDiag'
 $stable=Get-StableTag $release
 if([version]$env:WSD_LOCAL_STABLE -ge $stable){Send-State "READY $stable";return}
 Test-Cancel
 $package=Get-AppxPackage -Name Microsoft.DesktopAppInstaller -ErrorAction SilentlyContinue|Where-Object PackageFamilyName -eq 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe'|Select-Object -First 1
 if($package){
  $winget=Join-Path $package.InstallLocation 'winget.exe'
  if((Test-Path -LiteralPath $winget) -and (Test-MicrosoftFile $winget)){
   & $winget show --id Microsoft.PowerShell --exact --source winget --version "$stable" --accept-source-agreements --disable-interactivity | Out-Null
   if($LASTEXITCODE -eq 0){
    Test-Cancel
    Send-State 'WINGET'
    & $winget install --id Microsoft.PowerShell --exact --source winget --version "$stable" --architecture x64 --silent --disable-interactivity --accept-source-agreements --accept-package-agreements | Out-Null
    $rc=$LASTEXITCODE
    if($rc -eq 0){Send-State "READY $stable";return}
    if($rc -in 1223,1602,-2147023673){throw 'CANCELLED'}
    # Do not start a second installer after an interrupted installation.
    throw "WINGET_EXIT_$rc"
   }
  }
 }
 Test-Cancel
 $compatible=Select-CompatibleMsi @($release) 'x64' $stable
 if(!$compatible){
  $all=Invoke-RestMethod -Uri 'https://api.github.com/repos/PowerShell/PowerShell/releases?per_page=50' -MaximumRedirection 0 -TimeoutSec 30 -UserAgent 'EXPC-WinDiag'
  $compatible=Select-CompatibleMsi $all 'x64' $stable
  if(!$compatible){throw 'NO_COMPATIBLE_MSI'}
  Send-State "MSI_FALLBACK $($compatible.Version) $stable"
  $release=$compatible.Release;$stable=$compatible.Version
  if([version]$env:WSD_LOCAL_STABLE -ge $stable){Send-State "READY $env:WSD_LOCAL_STABLE";return}
 }
 Test-Cancel
 $name="PowerShell-$stable-win-x64.msi"
 $asset=$release.assets|Where-Object name -ceq $name|Select-Object -First 1
 $url="https://github.com/PowerShell/PowerShell/releases/download/v$stable/$name"
 if(!$asset -or $asset.browser_download_url -cne $url -or $asset.size -le 0 -or $asset.size -gt 500000000){throw 'NO_COMPATIBLE_MSI'}
 $folder=Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
 [void][IO.Directory]::CreateDirectory($folder)
 $path=Join-Path $folder $name
 $uri=[Uri]$url
 $clock=[Diagnostics.Stopwatch]::StartNew()
 for($i=0;$i -lt 5;$i++){
  if($uri.Scheme -ne 'https' -or $uri.Host -notin 'github.com','release-assets.githubusercontent.com','objects.githubusercontent.com' -or !$uri.IsDefaultPort -or $uri.UserInfo){throw 'REDIRECT_REJECTED'}
  $req=[Net.HttpWebRequest]::Create($uri);$req.AllowAutoRedirect=$false;$req.Timeout=25000;$req.ReadWriteTimeout=25000
  $res=$req.GetResponse()
  try{
   if([int]$res.StatusCode -in 301,302,303,307,308){$uri=[Uri]::new($uri,$res.Headers['Location']);continue}
   if([int]$res.StatusCode -ne 200){throw 'DOWNLOAD_FAILED'}
   $inputStream=$res.GetResponseStream();$outputStream=[IO.File]::Open($path,'CreateNew','Write','None')
   try{
    $buffer=[byte[]]::new(65536);$last=-1
    while(($n=$inputStream.Read($buffer,0,$buffer.Length)) -gt 0){
     Test-Cancel
     if($outputStream.Length+$n -gt $asset.size -or $clock.Elapsed.TotalSeconds -gt 300){throw 'DOWNLOAD_LIMIT'}
     $outputStream.Write($buffer,0,$n);$pct=[int][Math]::Floor(100*$outputStream.Length/$asset.size)
     if($last -ne $pct){Send-State "DOWNLOAD $pct%";$last=$pct}
    }
    if($outputStream.Length -ne $asset.size){throw 'INCOMPLETE_DOWNLOAD'}
   }finally{$outputStream.Dispose();$inputStream.Dispose()}
   break
  }finally{$res.Dispose()}
 }
 Test-Cancel
 Send-State 'VERIFY'
 if(!(Test-Path -LiteralPath $path) -or !(Test-MicrosoftFile $path)){throw 'INVALID_PUBLISHER'}
 if($asset.digest -and $asset.digest -ne ('sha256:'+(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash)){throw 'DIGEST_MISMATCH'}
 $engine=New-Object -ComObject WindowsInstaller.Installer
 $db=$engine.OpenDatabase($path,0)
 $summary=$db.SummaryInformation(0)
 $view=$db.OpenView("SELECT ``Value`` FROM ``Property`` WHERE ``Property``='ProductName'")
 $view.Execute();$product=$view.Fetch().StringData(1);$view.Close()
 if($summary.Property(7) -notmatch '^x64(;|$)' -or $product -notmatch '^PowerShell(?:\s|$)'){throw 'INVALID_MSI_IDENTITY'}
 $view=$db.OpenView("SELECT ``Value`` FROM ``Property`` WHERE ``Property``='ProductVersion'")
 $view.Execute();$actual=[version]$view.Fetch().StringData(1);$view.Close()
 if($actual.ToString(3) -ne $stable.ToString(3)){throw 'INVALID_MSI_VERSION'}
 foreach($obj in @($view,$summary,$db,$engine)){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($obj)}
 Test-Cancel
 Send-State 'INSTALL'
 $msi=Join-Path ([Environment]::GetFolderPath('System')) 'msiexec.exe'
 $proc=Start-Process -FilePath $msi -ArgumentList ('/i "'+$path+'" /qn /norestart') -WindowStyle Hidden -Wait -PassThru
 if($proc.ExitCode -in 1602,1223){throw 'CANCELLED'}
 if($proc.ExitCode -eq 3010){throw 'RESTART_REQUIRED'}
 if($proc.ExitCode -ne 0){throw "MSI_EXIT_$($proc.ExitCode)"}
 Send-State "READY $stable"
}catch{
 $reason=$_.Exception.Message
 if($reason -cnotmatch '^[A-Z0-9_-]+$'){$reason=if($_.Exception -is [Net.WebException]){'NETWORK_OR_PROXY'}else{'INSTALL_OR_ACCESS_FAILED'}}
 Send-State "ERROR $reason"
 exit 1
}finally{
 if($folder -and $path -and (Test-Path -LiteralPath $path)){Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue}
 if($folder -and [IO.Directory]::Exists($folder)){try{[IO.Directory]::Delete($folder)}catch{}}
 if($owns){$mutex.ReleaseMutex()};$mutex.Dispose()
}
