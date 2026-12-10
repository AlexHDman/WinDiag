# Tests the real read-only Storage functions with synthetic storage providers.
$ErrorActionPreference='Stop'
$source=Join-Path (Split-Path -Parent $PSScriptRoot) 'embedded/WinStateDiag/StorageOptimization.ps1'
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$null,[ref]$errors)
if($errors.Count){throw 'Storage provider syntax failed'}
foreach($node in $ast.EndBlock.Statements) {
    if($node -is [Management.Automation.Language.FunctionDefinitionAst]){
        . ([scriptblock]::Create($node.Extent.Text))
    }
}
$script:checks=0
function Require($value,$label) {if(!$value){throw $label};$script:checks++}
$disk=[pscustomobject]@{
    Number=0; FriendlyName='Netac NVMe SSD 256GB'; Size=256060514304
    BusType='NVMe'; HealthStatus='Healthy'; OperationalStatus='Online'
    SerialNumber='FIXTURE-0'; UniqueId='fixture0'; IsOffline=$false
    IsReadOnly=$false; IsClustered=$false
}
$physical=[pscustomobject]@{
    DeviceId='37'; FriendlyName=$disk.FriendlyName; Size=$disk.Size
    SerialNumber='FIXTURE-0'; UniqueId='unrelated-id'; MediaType='SSD'; BusType='NVMe'
}
$path='\\?\Volume{a29491b7-adaa-4d8e-a601-4d7b292d608a}\'
$partition=[pscustomobject]@{
    DiskNumber=0; AccessPaths=@($path); Offset=1048576; PartitionNumber=3
    DriveLetter='C'; IsOffline=$false; IsReadOnly=$false
}
$volume=[pscustomobject]@{
    DriveType='Fixed'; Path=$path; DriveLetter='C'; FileSystem='NTFS'
    HealthStatus='Healthy'; OperationalStatus='OK'; Size=232GB; SizeRemaining=53GB
}
function Get-Disk {if($scenario -eq 'disk-fails'){throw [UnauthorizedAccessException]::new('fixture denied')}; if($scenario -ne 'empty'){$disk}}
function Get-Volume {if($scenario -eq 'volume-fails'){throw 'fixture volume provider failure'}; if($scenario -ne 'empty'){$volume}}
function Get-Partition {if($scenario -ne 'empty'){$partition}}
function Get-PhysicalDisk {if($scenario -eq 'media-fails'){throw 'fixture media provider failure'}; if($scenario -ne 'empty'){$physical}}
function Get-CimInstance {
    param([string]$ClassName,[string]$Namespace,[int]$OperationTimeoutSec)
    switch($ClassName){
        Win32_DiskDrive {
            if($scenario -ne 'empty'){
                [pscustomobject]@{Index=0; Model=$disk.FriendlyName; SerialNumber=$disk.SerialNumber; Size=$disk.Size; InterfaceType='SCSI'}
            }
        }
        MSFT_PhysicalDisk {
            [pscustomobject]@{DeviceId='77';SerialNumber=$disk.SerialNumber;Size=$disk.Size;MediaType=4;BusType=17}
        }
        default { [pscustomobject]@{LastBootUpTime=[DateTime]'2026-12-07'} }
    }
}
function Confirm-Extent { 'PARTITION_GUID' }
function Read-VolumeTrim { @{supported=$true} }
function Read-Settings { @{} }
function Read-TrimPolicy { @{} }

$scenario='one'
$single=(Read-Inventory $true).snapshot
Require ($single.disks.Count -eq 1 -and $single.disks[0].index -eq 0) 'The physical index must come from Get-Disk.'
Require ($single.volumes.Count -eq 1 -and $single.volumes[0].disk_index -eq 0) 'C: is linked to PhysicalDrive0.'
Require ($single.disks[0].media -eq 'SSD') 'NVMe remains an SSD.'
$encoded=ConvertTo-Json -InputObject $single -Depth 10 -Compress
Require ($encoded -match '"disks":\[\{' -and $encoded -match '"volumes":\[\{') 'Singletons must remain JSON arrays.'
$scenario='disk-fails'
$fallback=(Read-Inventory $true).snapshot
Require ($fallback.disks.Count -eq 1 -and $fallback.disks[0].index -eq 0) 'Win32 fallback must retain the physical Disk 0.'
Require ($fallback.disks[0].media -eq 'SSD' -and $fallback.disks[0].bus -eq 'NVMe') 'Media fallback requires serial match independently of DeviceId.'
Require (!$fallback.disks[0].direct -and !$fallback.disks[0].key) 'Display fallback is not authority for maintenance.'
Require ($fallback.warnings -contains 'SOURCE:GET_DISK:ACCESS_DENIED' -and $fallback.warnings -contains 'FALLBACK:WIN32_DISK_DRIVE') 'Report lost the failed and fallback sources.'
$strict=(Read-Inventory $false)
Require (!$strict.snapshot.disks.Count -and !$strict.native.Count) 'The maintenance executor must not use display fallback.'
$scenario='volume-fails'
$partial=(Read-Inventory $true).snapshot
Require ($partial.disks.Count -eq 1 -and !$partial.volumes.Count) 'Volume failure must preserve disk discovery.'
$scenario='media-fails'
$alt=(Read-Inventory $true).snapshot
Require ($alt.disks[0].media -eq 'SSD' -and $alt.warnings -contains 'FALLBACK:MSFT_PHYSICAL_DISK') 'Media fallback must preserve NVMe.'
$scenario='empty'
$empty=(Read-Inventory $true).snapshot
Require (!$empty.disks.Count -and !$empty.volumes.Count -and !$empty.warnings.Count) 'An empty provider result must remain distinguishable from a failure.'
Write-Output "$checks Storage inventory fixture checks PASS ($($PSVersionTable.PSVersion))"
