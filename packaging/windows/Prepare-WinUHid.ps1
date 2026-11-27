[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('x86_64', 'arm64')]
    [string] $Architecture,

    [string] $SignedPackageUrl,
    [string] $SignedPackageSha256,
    [switch] $AllowTestSigning,
    [string] $SourceArchive,
    [string] $WdkArchive
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$PSNativeCommandUseErrorActionPreference = $true

function Resolve-Archive([string] $LocalFile, [string] $Url, [string] $Sha256, [string] $Destination) {
    if ($LocalFile) {
        $archive = (Resolve-Path -LiteralPath $LocalFile).Path
    } else {
        $uri = [Uri] $Url
        if (!$uri.IsAbsoluteUri -or $uri.Scheme -ne 'https') { throw 'Driver downloads require an HTTPS URL.' }
        Invoke-WebRequest -Uri $uri -OutFile $Destination
        $archive = $Destination
    }
    if ($Sha256 -notmatch '^[0-9a-fA-F]{64}$' -or (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $Sha256) {
        throw "SHA-256 mismatch for $archive"
    }
    return $archive
}

if ([bool] $SignedPackageUrl -ne [bool] $SignedPackageSha256) {
    throw 'Set both the signed WinUHid archive URL and its SHA-256.'
}
if (!$SignedPackageUrl -and (!$AllowTestSigning -or $Architecture -ne 'x86_64')) {
    Write-Output "No bundled WinUHid package configured for $Architecture."
    exit 0
}

$parent = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$workspace = Join-Path $parent ('openlogi-winuhid-' + [Guid]::NewGuid().ToString('N'))
$package = Join-Path $workspace 'package'
$null = New-Item -Path $package -ItemType Directory
$testSigning = !$SignedPackageUrl

if ($SignedPackageUrl) {
    $archive = Resolve-Archive '' $SignedPackageUrl $SignedPackageSha256 (Join-Path $workspace 'signed.zip')
    Expand-Archive -LiteralPath $archive -DestinationPath $package
    if (Test-Path -LiteralPath (Join-Path $package 'OpenLogiHidTest.cer')) {
        throw 'The signed WinUHid override must not contain a test certificate.'
    }
} else {
    $revision = 'd6cebbef5c7909168d1f881185be8f607d6aefd4'
    $sourceHash = '6B2B53698A3A386819F0C6923842241DCA9D43BD84CA397C0079DF986C404B25'
    $wdkVersion = '10.0.26100.6584'
    $wdkHash = 'C393D03DFB640B5C92F546B32F6770EF68CD3AAF691956E7D66D8E2C28A1B55E'
    $sdkVersion = '10.0.26100.0'
    $sourceZip = Resolve-Archive $SourceArchive "https://codeload.github.com/cgutman/WinUHid/zip/$revision" $sourceHash (Join-Path $workspace 'source.zip')
    $wdkZip = Resolve-Archive $WdkArchive "https://api.nuget.org/v3-flatcontainer/microsoft.windows.wdk.x64/$wdkVersion/microsoft.windows.wdk.x64.$wdkVersion.nupkg" $wdkHash (Join-Path $workspace 'wdk.zip')
    $source = Join-Path $workspace "source\WinUHid-$revision\WinUHid Driver"
    $wdk = Join-Path $workspace 'wdk\c'
    Expand-Archive -LiteralPath $sourceZip -DestinationPath (Join-Path $workspace 'source')
    [IO.Compression.ZipFile]::ExtractToDirectory($wdkZip, (Join-Path $workspace 'wdk'))

    $vswhere = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio\Installer\vswhere.exe'
    $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (!$vs) { throw 'Install the Visual Studio MSVC x64 tools.' }
    $toolsVersion = (Get-Content -LiteralPath (Join-Path $vs 'VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt') -Raw).Trim()
    $msvc = Join-Path $vs "VC\Tools\MSVC\$toolsVersion"
    $compiler = Join-Path $msvc 'bin\Hostx64\x64'
    $sdk = (Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows Kits\Installed Roots').KitsRoot10
    $sdkTools = Join-Path $sdk "bin\$sdkVersion"
    $env:INCLUDE = @("$msvc\include", "$sdk\Include\$sdkVersion\ucrt", "$sdk\Include\$sdkVersion\shared", "$sdk\Include\$sdkVersion\um", "$wdk\Include\$sdkVersion\shared", "$wdk\Include\$sdkVersion\um", "$wdk\Include\wdf\umdf\2.33") -join ';'
    $env:LIB = @("$msvc\lib\x64", "$sdk\Lib\$sdkVersion\ucrt\x64", "$sdk\Lib\$sdkVersion\um\x64", "$wdk\Lib\$sdkVersion\um\x64") -join ';'

    $driverSource = Join-Path $source 'WinUHid.c'
    $driverObject = Join-Path $workspace 'WinUHid.obj'
    $driverDll = Join-Path $package 'WinUHidDriver.dll'
    & "$sdkTools\x64\tracewpp.exe" -um "-cfgdir:$sdkTools\WppConfig\Rev1" "-odir:$workspace" "-scan:$source\Trace.h" $driverSource
    & "$compiler\cl.exe" /nologo /c /O2 /MT /W3 /guard:cf /DWIN32 /D_AMD64_ /DUMDF_USING_NTSTATUS /DUMDF_VERSION_MAJOR=2 /DUMDF_VERSION_MINOR=33 /DWPP_MACRO_USE_KM_VERSION_FOR_UM=1 "/I$workspace" "/Fo$driverObject" $driverSource
    # The DLL loader needs the normal CRT entry. WUDFHost calls the exported
    # FxDriverEntryUm separately after loading the DLL.
    & "$compiler\link.exe" /NOLOGO /DLL /SUBSYSTEM:WINDOWS /MACHINE:X64 /GUARD:CF /NXCOMPAT /DYNAMICBASE /OPT:REF /OPT:ICF /INCLUDE:FxDriverEntryUm "/OUT:$driverDll" "/IMPLIB:$workspace\WinUHidDriver.lib" $driverObject "$wdk\Lib\wdf\umdf\x64\2.33\WdfDriverStubUm.lib" ntdll.lib mincore.lib advapi32.lib

    $module = [Runtime.InteropServices.NativeLibrary]::Load($driverDll)
    try {
        $null = [Runtime.InteropServices.NativeLibrary]::GetExport($module, 'FxDriverEntryUm')
    } finally {
        [Runtime.InteropServices.NativeLibrary]::Free($module)
    }

    $inf = Join-Path $package 'WinUHidDriver.inf'
    Copy-Item -LiteralPath (Join-Path $source 'WinUHidDriver.inf') -Destination $inf
    & "$wdk\bin\$sdkVersion\x64\stampinf.exe" -f $inf -a amd64 -u 2.33.0 -d 11/27/2026 -v 1.0.0.1

    $rsa = [Security.Cryptography.RSA]::Create(3072)
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
        'CN=OpenLogi HID Test', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256,
        [Security.Cryptography.RSASignaturePadding]::Pkcs1
    )
    $oids = [Security.Cryptography.OidCollection]::new()
    $null = $oids.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids, $false))
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new([Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true))
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true))
    $certificate = $request.CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddDays(90))
    $pfx = Join-Path $workspace 'temporary-signing-key.pfx'
    $password = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    try {
        [IO.File]::WriteAllBytes($pfx, $certificate.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $password))
        [IO.File]::WriteAllBytes((Join-Path $package 'OpenLogiHidTest.cer'), $certificate.RawData)
        & "$sdkTools\x64\signtool.exe" sign /fd SHA256 /f $pfx /p $password $driverDll
        & "$wdk\bin\$sdkVersion\x86\Inf2Cat.exe" "/driver:$package" /os:10_CO_X64,10_NI_X64,10_GE_X64 /uselocaltime
        & "$sdkTools\x64\signtool.exe" sign /fd SHA256 /f $pfx /p $password (Join-Path $package 'WinUHidDriver.cat')
        Write-Output "WinUHid test certificate thumbprint: $($certificate.Thumbprint)"
    } finally {
        if (Test-Path -LiteralPath $pfx) { Remove-Item -LiteralPath $pfx }
        $certificate.Dispose()
        $rsa.Dispose()
    }
}

foreach ($file in 'WinUHidDriver.inf', 'WinUHidDriver.dll', 'WinUHidDriver.cat') {
    if (!(Test-Path -LiteralPath (Join-Path $package $file) -PathType Leaf)) {
        throw "The WinUHid package is missing $file."
    }
}
Add-Type -AssemblyName System.Security.Cryptography.Pkcs
$catalog = [Security.Cryptography.Pkcs.SignedCms]::new()
$catalog.Decode([IO.File]::ReadAllBytes((Join-Path $package 'WinUHidDriver.cat')))
$catalog.CheckSignature($true)

$dll = [IO.File]::ReadAllBytes((Join-Path $package 'WinUHidDriver.dll'))
$peOffset = [BitConverter]::ToInt32($dll, 0x3c)
$machine = [BitConverter]::ToUInt16($dll, $peOffset + 4)
$expectedMachine = if ($Architecture -eq 'arm64') { 0xaa64 } else { 0x8664 }
if ($machine -ne $expectedMachine) { throw "The WinUHid package is not for $Architecture." }

if ($env:GITHUB_ENV) {
    "OPENLOGI_WINDOWS_HID_DRIVER_DIR=$package" | Add-Content -LiteralPath $env:GITHUB_ENV
    if ($testSigning) { 'OPENLOGI_WINDOWS_HID_ALLOW_TEST_CERTIFICATE=1' | Add-Content -LiteralPath $env:GITHUB_ENV }
}
Write-Output "WinUHid driver package: $package"
