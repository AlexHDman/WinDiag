# $Mode: Catalog, Symbols or Download. Only the official, same-host descriptor.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$server='windbg.download.prss.microsoft.com'
$descriptor="https://$server/dbazure/prod/1-0-0/windbg.appinstaller"
function Receive-Microsoft([uri]$Uri, [string]$File) {
    if ($Uri.Scheme -ne 'https' -or $Uri.Port -ne 443 -or $Uri.Host -ne $server -or $Uri.UserInfo) { throw 'Invalid Microsoft origin' }
    $request=[Net.HttpWebRequest]::Create($Uri)
    $request.AllowAutoRedirect=$false
    $request.Timeout=15000
    $request.ReadWriteTimeout=20000
    $response=$request.GetResponse()
    try {
        if([int]$response.StatusCode -ne 200){throw "HTTP $([int]$response.StatusCode)"}
        $n=$response.ContentLength
        $limit=if($File){2GB}else{64KB}
        if($n -gt $limit){throw 'Response too large'}
        $buf=New-Object byte[] 65536
        $sink=if($File){[IO.File]::Open($File,'CreateNew','Write','None')}else{[IO.MemoryStream]::new()}
        try {
            $stream=$response.GetResponseStream()
            $last=-1
            while(($got=$stream.Read($buf,0,$buf.Length)) -gt 0){
                if($sink.Length+$got -gt $limit){throw 'Download too large'}
                $sink.Write($buf,0,$got)
                if($File -and $n -gt 0){
                    $pct=[math]::Floor($sink.Length*100.0/$n)
                    if($pct -ne $last){$last=$pct; "Download $pct% $($sink.Length) B / $n B"}
                }
            }
            if($n -ge 0 -and $sink.Length -ne $n){throw 'Incomplete response'}
            if(!$File){return [Text.Encoding]::UTF8.GetString($sink.ToArray()).TrimStart([char]0xFEFF)}
            $sink.Flush($true)
        }finally{$sink.Dispose()}
    }finally{$response.Dispose()}
}
try {
    if($Mode -eq 'Symbols'){
        $req=[Net.HttpWebRequest]::Create('https://msdl.microsoft.com/download/symbols/')
        $req.Method='HEAD';$req.Timeout=12000;$req.AllowAutoRedirect=$false
        try{$res=$req.GetResponse()}catch [Net.WebException]{$res=$_.Exception.Response;if(!$res){throw}}
        $code=[int]$res.StatusCode;$res.Dispose()
        if($code -ge 400 -and $code -ne 404){throw "HTTP $code"}
        "HTTPS msdl.microsoft.com · HTTP $code";return
    }
    if($env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -or [Environment]::OSVersion.Version.Build -lt 14393){throw 'INCOMPATIBLE'}
    $xml=Receive-Microsoft $descriptor ''
    $doc=[Xml.XmlDocument]::new()
    $doc.XmlResolver=$null
    $safe=[Xml.XmlReaderSettings]::new()
    $safe.DtdProcessing='Prohibit';$safe.XmlResolver=$null
    $reader=[Xml.XmlReader]::Create([IO.StringReader]::new($xml),$safe)
    try{$doc.Load($reader)}finally{$reader.Dispose()}
    $b=$doc.AppInstaller.MainBundle
    if($b.Name -cne 'Microsoft.WinDbg' -or $b.Publisher -cne 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' -or $b.Version -notmatch '^\d+\.\d+\.\d+\.\d+$' -or $b.Uri -notmatch '^https://windbg\.download\.prss\.microsoft\.com/dbazure/prod/[0-9-]+/windbg\.msixbundle$'){throw 'Unrecognized Microsoft.WinDbg descriptor'}
    if($Mode -eq 'Catalog'){[string]$b.Version;return}
    if($Mode -ne 'Download' -or !$env:WSD_WINDBG_DEST){throw 'No destination'}
    "Microsoft MSIX $($b.Version)"
    Receive-Microsoft $b.Uri $env:WSD_WINDBG_DEST
    "SHA256 $((Get-FileHash -LiteralPath $env:WSD_WINDBG_DEST -Algorithm SHA256).Hash)"
}catch{[Console]::Error.WriteLine($_.Exception.Message);exit 1}
