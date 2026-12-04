# Сжимает shim.exe для ресурса flan.exe (DESIGN.md §7.4, §10): "FSHZ", исходный размер (uint32 LE), raw deflate.
# Распаковывает клиент тем же tinfl, что и индекс. Запускается при сборке flan (цель PackShim в flan.vcxproj)
# под Windows PowerShell 5.1: клиенту PowerShell не нужен, только сборке.
param([Parameter(Mandatory)][string]$In, [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = "Stop"

$raw = [IO.File]::ReadAllBytes($In)
$packed = New-Object IO.MemoryStream
$deflate = New-Object IO.Compression.DeflateStream($packed, [IO.Compression.CompressionLevel]::Optimal, $true)
$deflate.Write($raw, 0, $raw.Length)
$deflate.Dispose()

$file = New-Object IO.MemoryStream
$file.Write([Text.Encoding]::ASCII.GetBytes("FSHZ"), 0, 4)
$file.Write([BitConverter]::GetBytes([uint32]$raw.Length), 0, 4)
$packed.Position = 0
$packed.CopyTo($file)

# Атомарно: при сбое не остаётся половины ресурса.
[IO.File]::WriteAllBytes("$Out.tmp", $file.ToArray())
Move-Item -LiteralPath "$Out.tmp" -Destination $Out -Force
Write-Host ("pack-shim: {0} -> {1} bytes" -f $raw.Length, $file.Length)
