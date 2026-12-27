# unpackvet installer for Windows PowerShell. Read it before piping to iex.
# Downloads the latest GitHub Release asset, verifies SHA256 against
# SHA256SUMS.txt, installs to %LOCALAPPDATA%\Programs\unpackvet (no admin,
# no telemetry) and adds that folder to your user PATH.
$ErrorActionPreference = "Stop"
$Name = "unpackvet"; $Repo = "xiaoyuzhou21/unpackvet"
if ($env:PROCESSOR_ARCHITECTURE -ne "AMD64") {
  throw "error: only Windows x86_64 prebuilt binaries are published; see https://github.com/$Repo/releases"
}
$tag = $env:UNPACKVET_VERSION
if (-not $tag) {
  $resp = Invoke-WebRequest "https://github.com/$Repo/releases/latest" -MaximumRedirection 0 -ErrorAction SilentlyContinue
  $tag = ($resp.Headers.Location -split '/tag/')[-1]
}
$asset = "$Name-windows-x86_64.exe"
$base = "https://github.com/$Repo/releases/download/$tag"
$tmp = Join-Path $env:TEMP ("unpackvet-install-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  Write-Host "Downloading $asset ($tag) ..."
  Invoke-WebRequest "$base/$asset" -OutFile (Join-Path $tmp $asset)
  Invoke-WebRequest "$base/SHA256SUMS.txt" -OutFile (Join-Path $tmp "SHA256SUMS.txt")
  $line = Get-Content (Join-Path $tmp "SHA256SUMS.txt") | Where-Object { $_ -match [regex]::Escape($asset) + '$' } | Select-Object -First 1
  if (-not $line) { throw "error: $asset not listed in SHA256SUMS.txt" }
  $expected = ($line -split '\s+')[0].ToLower()
  $actual = (Get-FileHash (Join-Path $tmp $asset) -Algorithm SHA256).Hash.ToLower()
  if ($actual -ne $expected) { throw "error: SHA256 mismatch for $asset" }
  Write-Host "SHA256 verified."
  $dir = Join-Path $env:LOCALAPPDATA "Programs\$Name"
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  if ("true" -eq "true") {
    Copy-Item (Join-Path $tmp $asset) (Join-Path $dir "$Name.exe") -Force
  } else {
    Expand-Archive (Join-Path $tmp $asset) -DestinationPath $tmp -Force
    $exe = Get-ChildItem -Path $tmp -Recurse -Filter "$Name.exe" | Select-Object -First 1
    if (-not $exe) { throw "error: $Name.exe not found in $asset" }
    Copy-Item $exe.FullName (Join-Path $dir "$Name.exe") -Force
  }
  $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
  if (($userPath -split ';') -notcontains $dir) {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$dir", "User")
    Write-Host "Added $dir to your user PATH (open a new terminal to pick it up)."
  }
  $env:Path = "$env:Path;$dir"
  Write-Host "Installed: $dir\$Name.exe"
  & (Join-Path $dir "$Name.exe") --version
} finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
