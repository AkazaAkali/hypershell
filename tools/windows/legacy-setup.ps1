# Run from an administrator-approved LocalSystem provisioning session.
# This script does not elevate itself or change the user's shell settings.
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Install')][string]$Runtime,
    [Parameter(Mandatory, ParameterSetName = 'Install')]
    [ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$Sha256,
    [Parameter(Mandatory, ParameterSetName = 'Install')][ValidatePattern('^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$')][string]$CallerSid,
    [Parameter(ParameterSetName = 'Install')][switch]$GrantWorkerInteractiveLogon,
    [Parameter(Mandatory, ParameterSetName = 'Remove')][switch]$Remove
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$name = 'HyperShellLegacy'
$parent = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperShell'
$root = Join-Path $parent 'Legacy'
$exe = Join-Path $root 'hypershell.exe'
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$protected = 'O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'

if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') {
    throw 'Legacy setup requires a trusted LocalSystem provisioning session.'
}

function New-ProtectedDirectory([string]$Path) {
    if (Test-Path -LiteralPath $Path) { throw "Refusing to use an existing directory: $Path" }
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetSecurityDescriptorSddlForm($protected)
    $created = [IO.Directory]::CreateDirectory($Path, $acl)
    if (($created.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-Acl -LiteralPath $Path).Sddl -ne $protected) {
        throw 'Legacy setup could not establish its private installation directory.'
    }
}

function Resolve-DirectPath([string]$Path, [bool]$Directory) {
    if ($Path -notmatch '^[a-zA-Z]:\\' -or $Path.Contains('"')) {
        throw 'Use an absolute path on a local drive.'
    }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -ne $Directory) { throw 'Incorrect path type.' }
    $value = $item.FullName
    while ($item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Legacy setup does not accept reparse points.'
        }
        $up = [IO.Path]::GetDirectoryName($item.FullName)
        $item = if ($up) { Get-Item -LiteralPath $up -Force } else { $null }
    }
    return $value
}

function Invoke-Sc([string[]]$Arguments) {
    & $sc @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) { throw ('Service Control Manager rejected: ' + $Arguments[0]) }
}

function Wait-ServiceRemoved {
    for ($i = 0; $i -lt 50; $i++) {
        if (!(Get-Service -Name $name -ErrorAction SilentlyContinue)) { return }
        Start-Sleep -Milliseconds 100
    }
    throw 'Legacy service deletion is still pending. Installation records were preserved.'
}

function Remove-ExactDirectories([string[]]$Directories) {
    foreach ($dir in $Directories) { [IO.Directory]::Delete($dir, $false) }
}

# Keep the password in unmanaged memory only for the duration of LogonUserW.
function Initialize-WorkerLogon {
    if ('HyperShell.WorkerLogon' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;

namespace HyperShell {
    public static class WorkerLogon {
        [StructLayout(LayoutKind.Sequential)]
        struct Attributes {
            public uint Length;
            public IntPtr Root, Name;
            public uint Flags;
            public IntPtr Descriptor, Quality;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct Right {
            public ushort Length, MaximumLength;
            public IntPtr Buffer;
        }
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        static extern bool LogonUserW(string user, string domain, IntPtr password,
            int type, int provider, out IntPtr token);
        [DllImport("kernel32.dll")]
        static extern bool CloseHandle(IntPtr handle);
        [DllImport("advapi32.dll")]
        static extern uint LsaOpenPolicy(IntPtr system, ref Attributes attributes,
            uint access, out IntPtr handle);
        [DllImport("advapi32.dll")]
        static extern uint LsaAddAccountRights(IntPtr handle, byte[] sid, ref Right right, uint count);
        [DllImport("advapi32.dll")]
        static extern uint LsaRemoveAccountRights(IntPtr handle, byte[] sid, byte all, ref Right right, uint count);
        [DllImport("advapi32.dll")]
        static extern uint LsaClose(IntPtr handle);
        [DllImport("advapi32.dll")]
        static extern int LsaNtStatusToWinError(uint status);

        public static int Probe(string user, SecurityIdentifier sid, SecureString secret) {
            IntPtr password = Marshal.SecureStringToGlobalAllocUnicode(secret);
            IntPtr token = IntPtr.Zero;
            try {
                const int interactive = 2, defaultProvider = 0;
                if (!LogonUserW(user, ".", password, interactive, defaultProvider, out token))
                    return Marshal.GetLastWin32Error();
                using (WindowsIdentity identity = new WindowsIdentity(token)) {
                    if (!sid.Equals(identity.User)) throw new InvalidOperationException("Unexpected worker SID.");
                }
                return 0;
            } finally {
                Marshal.ZeroFreeGlobalAllocUnicode(password);
                if (token != IntPtr.Zero) CloseHandle(token);
            }
        }

        public static void SetRight(SecurityIdentifier sid, bool grant) {
            const string name = "SeInteractiveLogonRight";
            const uint lookupNames = 0x800, createAccount = 0x10;
            byte[] binary = new byte[sid.BinaryLength];
            sid.GetBinaryForm(binary, 0);
            Attributes attr = new Attributes();
            attr.Length = (uint)Marshal.SizeOf(attr);
            IntPtr policy;
            uint status = LsaOpenPolicy(IntPtr.Zero, ref attr,
                grant ? lookupNames | createAccount : lookupNames, out policy);
            if (status != 0) throw new Win32Exception(LsaNtStatusToWinError(status));
            try {
                Right right = new Right();
                right.Length = (ushort)(name.Length * 2);
                right.MaximumLength = (ushort)(right.Length + 2);
                right.Buffer = Marshal.StringToHGlobalUni(name);
                try {
                    status = grant ? LsaAddAccountRights(policy, binary, ref right, 1)
                                   : LsaRemoveAccountRights(policy, binary, 0, ref right, 1);
                    // Policy refresh can remove the entire LSA account before uninstall.
                    const uint objectNameNotFound = 0xC0000034;
                    if (!grant && status == objectNameNotFound) return;
                    if (status != 0) throw new Win32Exception(LsaNtStatusToWinError(status));
                } finally { Marshal.FreeHGlobal(right.Buffer); }
            } finally { LsaClose(policy); }
        }
    }
}
'@
}

function Confirm-WorkerLogon {
    $code = [HyperShell.WorkerLogon]::Probe($worker.Name, $worker.SID, $secure)
    if ($code -eq 1385) {
        if (!$GrantWorkerInteractiveLogon) {
            throw 'Worker logon denied (1385). No rights changed. Check SeDenyInteractiveLogonRight for the worker and its groups. With administrator approval, retry with -GrantWorkerInteractiveLogon.'
        }
        # Only the fresh local worker created by this installation is eligible.
        [HyperShell.WorkerLogon]::SetRight($worker.SID, $true)
        $script:workerRightGranted = $true
        $code = [HyperShell.WorkerLogon]::Probe($worker.Name, $worker.SID, $secure)
        if ($code -eq 1385) {
            throw 'Worker logon still denied (1385). Check SeDenyInteractiveLogonRight for the worker and its groups and effective domain policy. Deny rules were not changed.'
        }
    }
    if ($code -ne 0) { throw "Legacy worker logon failed (Windows error $code)." }
}

if ($Remove) {
    $service = Get-CimInstance Win32_Service -Filter "Name='$name'"
    $expected = '"' + $exe + '" __legacy-service'
    if (!$service -or $service.PathName -ne $expected -or $service.StartName -ne 'LocalSystem') {
        throw 'Refusing to remove a service that is not this Legacy installation.'
    }
    [void](Resolve-DirectPath $exe $false)
    if ((Get-Acl -LiteralPath $root).Sddl -ne $protected) {
        throw 'Unexpected Legacy installation directory security.'
    }
    $allowed = @('hypershell.exe', 'installation-v2', 'worker-dpapi-v1', 'worker-logon-grant', 'runs')
    foreach ($entry in Get-ChildItem -LiteralPath $root -Force) {
        if ($entry.Name -notin $allowed -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Unexpected Legacy installation entry; refusing destructive cleanup.'
        }
    }
    Stop-Service -Name $name
    $report = & $exe '__legacy-provision' 'uninstall-check'
    if ($LASTEXITCODE -ne 0) { throw 'Legacy recovery or service shutdown is incomplete.' }
    $bound = $report | ConvertFrom-Json
    $worker = Get-LocalUser -Name $bound.account
    if ($worker.SID.Value -ne $bound.sid -or
        $worker.Description -ne 'HyperShell dedicated Legacy worker') {
        throw 'Refusing to remove an unrecognized worker account.'
    }
    $receipt = Join-Path $root 'worker-logon-grant'
    if (Test-Path -LiteralPath $receipt) {
        Initialize-WorkerLogon
        [HyperShell.WorkerLogon]::SetRight($worker.SID, $false)
        Remove-Item -LiteralPath $receipt -Force
    }
    Invoke-Sc @('delete', $name)
    Wait-ServiceRemoved
    Remove-LocalUser -SID $worker.SID
    Remove-ExactDirectories @((Join-Path $root 'runs'))
    foreach ($leaf in $allowed | Where-Object { $_ -notin 'runs','worker-logon-grant' }) {
        Remove-Item -LiteralPath (Join-Path $root $leaf) -Force
    }
    Remove-ExactDirectories @($root, $parent)
    return
}

if ((Get-Service -Name $name -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $parent)) {
    throw 'A Legacy service or installation path already exists; nothing changed.'
}
$approved = [Security.Principal.SecurityIdentifier]::new($CallerSid)
if (!$approved.IsAccountSid() -or $approved.Value -cne $CallerSid) { throw 'Expected the approved account SID.' }
$image = [IO.File]::ReadAllBytes((Resolve-DirectPath $Runtime $false))
$hasher = [Security.Cryptography.SHA256]::Create()
try {
    $expectedHash = ([BitConverter]::ToString($hasher.ComputeHash($image))).Replace('-', '')
    if ($expectedHash -ne $Sha256) { throw 'HyperShell runtime SHA-256 mismatch.' }
} finally { $hasher.Dispose() }

Initialize-WorkerLogon
$workerRightGranted = $false
$random = New-Object byte[] 36
$generator = [Security.Cryptography.RandomNumberGenerator]::Create()
$secure = $null
$bytes = $null
$worker = $null
$created = @()
$serviceCreated = $false
try {
    foreach ($new in @($parent, $root, (Join-Path $root 'runs'))) {
        New-ProtectedDirectory $new
        $created = @($new) + $created
    }
    $file = [IO.File]::Open($exe, 'CreateNew', 'Write', 'None')
    try { $file.Write($image, 0, $image.Length); $file.Flush($true) } finally { $file.Dispose() }
    $generator.GetBytes($random)
    $bytes = [Text.Encoding]::ASCII.GetBytes([Convert]::ToBase64String($random) + 'Q!x7')
    $secure = New-Object Security.SecureString
    foreach ($value in $bytes) { $secure.AppendChar([char]$value) }
    $secure.MakeReadOnly()
    $workerName = 'hsl' + [Guid]::NewGuid().ToString('N').Substring(0, 16)
    $worker = New-LocalUser -Name $workerName -Password $secure -PasswordNeverExpires `
        -UserMayNotChangePassword -Description 'HyperShell dedicated Legacy worker'
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $worker

    Confirm-WorkerLogon
    if ($workerRightGranted) {
        New-Item -ItemType File -Path (Join-Path $root 'worker-logon-grant') | Out-Null
        Write-Output 'Granted SeInteractiveLogonRight to the new Legacy worker only.'
    }

    # Quote a short, fixed argument vector. Resolved SIDs reject quotes.
    $arg = @('__legacy-provision', 'prepare', $worker.Name, $worker.SID.Value, $approved.Value)
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $exe
    $start.Arguments = ($arg | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($start)
    try {
        $nativeError = $process.StandardError.ReadToEndAsync()
        $stream = $process.StandardInput.BaseStream
        try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Close() }
        if (!$process.WaitForExit(15000)) {
            $process.Kill()
            $process.WaitForExit()
            throw 'Legacy installation timed out.'
        }
        if ($process.ExitCode -ne 0) {
            $detail = $nativeError.GetAwaiter().GetResult().Trim()
            if (!$detail) { $detail = '(no stderr from the installation process)' }
            if ($detail.Length -gt 4096) { $detail = $detail.Substring(0, 4096) }
            $hex = $process.ExitCode.ToString('X8')
            throw "Legacy installation failed (exit $($process.ExitCode), 0x$hex): $detail"
        }
    } finally { $process.Dispose() }

    [void](New-Service -Name $name -BinaryPathName ('"' + $exe + '" __legacy-service') `
        -DisplayName 'HyperShell Windows Legacy' -StartupType Manual)
    $serviceCreated = $true
    Start-Service -Name $name
    Write-Output 'HyperShell Legacy installed. Use an explicit windows-legacy or custom Profile as the approved caller.'
    Write-Output ("Installed worker: {0} ({1})" -f $worker.Name, $worker.SID.Value)
    Write-Output 'Legacy worker interactive logon verified.'
    Write-Warning 'Give the agent exclusive use of the workspace until its tasks and permission cleanup finish. Pause writes, moves, replacements, and permission changes from host editors, Git, and sync tools. Allowed deletions affect the host files.'
} catch {
    $failure = $_
    try {
        if ($serviceCreated) {
            # Preserve all bindings if the live service cannot be stopped or its
            # journals cannot certify a clean uninstall.
            & $PSCommandPath -Remove
        } else {
            if ($workerRightGranted) {
                try { [HyperShell.WorkerLogon]::SetRight($worker.SID, $false) }
                catch { Write-Warning "Review worker SID $($worker.SID.Value): failed to remove SeInteractiveLogonRight. $_" }
            }
            if ($worker) { Remove-LocalUser -SID $worker.SID }
            if ($created -contains $root) {
                foreach ($leaf in 'hypershell.exe', 'installation-v2', 'worker-dpapi-v1', 'worker-logon-grant') {
                    $file = Join-Path $root $leaf
                    if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file -Force }
                }
            }
            Remove-ExactDirectories $created
        }
    } catch { Write-Warning "Legacy rollback incomplete. $_" }
    throw $failure
} finally {
    $generator.Dispose()
    [Array]::Clear($random, 0, $random.Length)
    if ($bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
    if ($secure) { $secure.Dispose() }
}
