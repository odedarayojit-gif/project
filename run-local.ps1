param(
	[int] $Port = 8090
)

$ErrorActionPreference = "Stop"
$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$jdkPath = Join-Path $projectRoot ".jdk\jdk8u492-b09"
$javaPath = Join-Path $jdkPath "bin\java.exe"

if (-not (Test-Path $javaPath)) {
	Write-Error "Portable JDK not found at $jdkPath. Install a JDK or download one into .jdk first."
	exit 1
}

$env:JAVA_HOME = (Resolve-Path $jdkPath).Path
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"

Set-Location $projectRoot
.\gradlew.bat bootRun --args="--server.port=$Port"
