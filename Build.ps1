$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
function Invoke-CargoBuild {
    & cargo @args
    if($LASTEXITCODE){throw "cargo failed ($LASTEXITCODE)"}
}
$meta = cargo metadata --format-version 1 --no-deps --locked | ConvertFrom-Json
$env:GULAG_PAYLOAD=Join-Path $meta.target_directory release
Invoke-CargoBuild build --release --bins --locked
Invoke-CargoBuild build --release --features installer --bin setup --locked
$setup=Join-Path $env:GULAG_PAYLOAD 'GULAG-Setup-x64.exe'
Copy-Item (Join-Path $env:GULAG_PAYLOAD setup.exe) $setup
$map=@{'GULAG'='gulag-rust';'GULAG.Service'='guard';'GULAG.Launch'='launch';'GULAG.Recovery'='recovery';'GULAG.Region'='region';'GULAG.Cli'='cli';'GULAG.Bridge'='cli';inspect='inspect'}
$log=[IO.Path]::GetTempFileName()
try {
    $proc=Start-Process -FilePath $setup -ArgumentList --verify -WindowStyle Hidden -Wait -PassThru -RedirectStandardOutput $log
    $rows=Get-Content -LiteralPath $log
} finally {
    Remove-Item -LiteralPath $log
}
if($proc.ExitCode -or $rows.Count -ne $map.Count){throw 'Setup failed'}
foreach($entry in $map.GetEnumerator()){
    $hash=(Get-FileHash (Join-Path $env:GULAG_PAYLOAD ($entry.Value+'.exe'))).Hash
    if("$hash  $($entry.Key).exe" -notin $rows){throw "Mismatch $($entry.Key)"}
}
"$((Get-FileHash $setup).Hash)  GULAG-Setup-x64.exe" | Set-Content "$setup.sha256" -Encoding ascii
Get-Content "$setup.sha256"
