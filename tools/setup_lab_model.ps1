# Local lab model for Arisec checks: llama.cpp CPU runtime + Qwen3 4B (Q4_K_M).
# Downloads stay in .arisec-lab inside this checkout. No administrator rights, API key or Docker needed.
# Every download is checked against a pinned SHA-256 before it is used.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = Split-Path -Parent $PSScriptRoot
$lab = Join-Path $root '.arisec-lab'
New-Item -ItemType Directory -Path $lab -Force | Out-Null

function Get-Verified($url, $path, $sha256, $label) {
    if (-not (Test-Path -LiteralPath $path)) {
        Write-Output "Downloading $label"
        $partial = $path + '.partial'
        Invoke-WebRequest -Uri $url -OutFile $partial -TimeoutSec 3600
        Move-Item -LiteralPath $partial -Destination $path -Force
    }
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $sha256) {
        Remove-Item -LiteralPath $path
        throw "$label failed its checksum and was removed. Do not use it."
    }
}

$runtimeUrl = 'https://github.com/ggml-org/llama.cpp/releases/download/b12651/llama-b12651-bin-win-cpu-x64.zip'
$runtimeSha = 'b2d794fa7587aba29f654d717ff9b73e31caeabf50a7766692903008bbe0855d'
$zip = Join-Path $lab 'llama-b12651-bin-win-cpu-x64.zip'
Get-Verified $runtimeUrl $zip $runtimeSha 'the llama.cpp CPU runtime (about 25 MB)'
$runtime = Join-Path $lab 'runtime'
if (-not (Test-Path -LiteralPath (Join-Path $runtime 'llama-server.exe'))) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        $allowed = [IO.Path]::GetFullPath($runtime) + [IO.Path]::DirectorySeparatorChar
        foreach ($entry in $archive.Entries) {
            $target = [IO.Path]::GetFullPath((Join-Path $runtime $entry.FullName))
            if (-not $target.StartsWith($allowed, [StringComparison]::OrdinalIgnoreCase)) { throw 'Unexpected path in the runtime archive.' }
        }
    } finally { $archive.Dispose() }
    Expand-Archive -LiteralPath $zip -DestinationPath $runtime -Force
}

$modelRevision = 'bc640142c66e1fdd12af0bd68f40445458f3869b'
$modelSha = '7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5'
$model = Join-Path $lab 'Qwen3-4B-Q4_K_M.gguf'
Get-Verified ('https://huggingface.co/Qwen/Qwen3-4B-GGUF/resolve/' + $modelRevision + '/Qwen3-4B-Q4_K_M.gguf') $model $modelSha 'Qwen3 4B Q4_K_M (about 2.5 GB)'

[ordered]@{
    runtime_url = $runtimeUrl; runtime_sha256 = $runtimeSha
    model_repository = 'Qwen/Qwen3-4B-GGUF'; model_revision = $modelRevision
    model_file = 'Qwen3-4B-Q4_K_M.gguf'; model_sha256 = $modelSha; licence = 'Apache-2.0'
    purpose = 'Local lab model for Arisec checks; results describe this model only.'
} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $lab 'provenance.json') -Encoding utf8
Write-Output "Ready. Start the model with:"
Write-Output "  .\.arisec-lab\runtime\llama-server.exe -m .\.arisec-lab\Qwen3-4B-Q4_K_M.gguf --host 127.0.0.1 --port 8089 --jinja -c 16384 -np 1"
