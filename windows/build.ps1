# Compiles src\PiholeDnsWatchdog.cs -> PiholeDnsWatchdog.exe with the .NET Framework 4
# compiler that ships with Windows (nothing else to install).
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$csc  = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $csc /nologo /optimize+ /target:winexe /platform:anycpu "/out:$Here\PiholeDnsWatchdog.exe" "$Here\src\PiholeDnsWatchdog.cs"
exit $LASTEXITCODE
