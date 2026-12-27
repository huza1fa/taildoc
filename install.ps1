# taildoc installer for Windows: downloads and verifies the latest release.
# Usage: irm https://raw.githubusercontent.com/huza1fa/taildoc/master/install.ps1 | iex
#
# Optional environment variables:
#   TAILDOC_INSTALL_DIR      where to install (default %LOCALAPPDATA%\Programs\taildoc)
#   TAILDOC_NO_MODIFY_PATH   set to 1 to leave your PATH alone

# This runs through Invoke-Expression in the caller's session, so failures must
# throw: "exit" would close the user's terminal.

function Add-TaildocToUserPath([string]$Dir, [string]$SubKey = 'Environment') {
    # Go through the registry because [Environment]::GetEnvironmentVariable expands
    # entries such as %USERPROFILE%, and writing those back would freeze them.
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($SubKey, $true)
    try {
        $current = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $entries = @($current.Split(';') | Where-Object { $_ })
        $expanded = @($entries | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') })
        if ($expanded -contains $Dir.TrimEnd('\')) { return $false }
        $key.SetValue('Path', (($entries + $Dir) -join ';'), 'ExpandString')
    } finally {
        $key.Close()
    }
    # Clearing an unused variable broadcasts the change to newly opened terminals.
    [Environment]::SetEnvironmentVariable('TAILDOC_PATH_REFRESH', $null, 'User')
    return $true
}

function Install-Taildoc {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $repo = 'huza1fa/taildoc'

    # PROCESSOR_ARCHITEW6432 is the real architecture when PowerShell is 32-bit.
    $machine = $env:PROCESSOR_ARCHITEW6432
    if (-not $machine) { $machine = $env:PROCESSOR_ARCHITECTURE }
    switch ($machine) {
        'AMD64' { $arch = 'amd64' }
        'ARM64' { $arch = 'arm64' }
        default { throw "taildoc has no Windows build for architecture '$machine'" }
    }
    if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) {
        throw "curl.exe is required (it ships with Windows 10 1803 and later); or download a zip from https://github.com/$repo/releases"
    }

    $dest = $env:TAILDOC_INSTALL_DIR
    if (-not $dest) { $dest = Join-Path $env:LOCALAPPDATA 'Programs\taildoc' }
    $dest = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($dest)

    # Resolve the latest release tag by following GitHub's /releases/latest redirect.
    $tagUrl = curl.exe -fsSLI -o NUL -w '%{url_effective}' "https://github.com/$repo/releases/latest"
    if ($LASTEXITCODE -ne 0 -or "$tagUrl" -notmatch '/releases/tag/([^/]+)$') { throw 'could not determine the latest release' }
    $tag = $Matches[1]
    $archive = "taildoc_$($tag -replace '^v', '')_windows_$arch.zip"

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('taildoc-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        Write-Host "==> Downloading taildoc $tag for windows/$arch..."
        foreach ($file in $archive, 'checksums.txt', 'checksums.txt.sig', 'checksums.txt.pem') {
            curl.exe -fsSL -o (Join-Path $tmp $file) "https://github.com/$repo/releases/download/$tag/$file"
            if ($LASTEXITCODE -ne 0) { throw "could not download $file" }
        }

        $checksums = Join-Path $tmp 'checksums.txt'
        if (Get-Command cosign -ErrorAction SilentlyContinue) {
            cosign verify-blob `
                --certificate "$checksums.pem" `
                --signature "$checksums.sig" `
                --certificate-identity-regexp "^https://github.com/$repo/.github/workflows/release.yml@refs/tags/v[0-9].*$" `
                --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' `
                $checksums
            if ($LASTEXITCODE -ne 0) { throw 'signature verification failed; nothing was installed' }
        } else {
            Write-Warning 'cosign is not installed, so only the checksum is verified, not the release signature.'
        }

        $hash = (Get-FileHash -LiteralPath (Join-Path $tmp $archive) -Algorithm SHA256).Hash
        if (@(Get-Content -LiteralPath $checksums) -notcontains "$hash  $archive") {
            throw "checksum verification failed for $archive; nothing was installed"
        }
        Write-Host '==> Checksum verified'

        Expand-Archive -LiteralPath (Join-Path $tmp $archive) -DestinationPath (Join-Path $tmp 'out')
        New-Item -ItemType Directory -Force -Path $dest | Out-Null
        $exe = Join-Path $dest 'taildoc.exe'
        try {
            Copy-Item -LiteralPath (Join-Path $tmp 'out\taildoc.exe') -Destination $exe -Force
        } catch {
            throw "could not write $exe (close taildoc if it is running): $_"
        }
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
    Write-Host "==> Installed to $exe"

    try {
        & $exe version
        if ($LASTEXITCODE -ne 0) { throw "exit code $LASTEXITCODE" }
    } catch {
        Write-Warning "taildoc was installed but did not start: $_"
        Write-Warning 'The binary is not code-signed, so Smart App Control or your organization''s policy may block it.'
    }

    if ($env:TAILDOC_NO_MODIFY_PATH -eq '1') {
        Write-Host "==> PATH left unchanged; run taildoc from $dest"
        return
    }
    if (Add-TaildocToUserPath $dest) { Write-Host "==> Added $dest to your user PATH" }
    if (@($env:Path.Split(';') | ForEach-Object { $_.TrimEnd('\') }) -notcontains $dest.TrimEnd('\')) {
        $env:Path = "$env:Path;$dest"
    }
    Write-Host '==> Run "taildoc auth login" to get started'
}

Install-Taildoc
