param(
    [Parameter(Mandatory)][string]$Root,
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][ValidateSet('Set', 'Read', 'Restore')][string]$Operation,
    [string]$Sddl
)

$ErrorActionPreference = 'Stop'
$rootPath = [IO.Path]::GetFullPath($Root)
$fixture = [IO.Path]::GetFullPath($Path)
if (!$fixture.StartsWith($rootPath + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The path must be a child of the test fixture root'
}
if ((Get-Item -LiteralPath $fixture -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'The ACL helper only accepts ordinary fixture objects'
}

if ($Operation -eq 'Restore') {
    $account = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $trustee = '*' + $account + ':F'
    icacls $fixture /grant:r $trustee | Out-Null
    if ($LASTEXITCODE) { throw 'Failed to restore access to the test fixture' }
    return
}

Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class TestAcl {
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(
        string sddl, uint revision, out IntPtr descriptor, IntPtr size);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool SetFileSecurity(string path, uint fields, IntPtr descriptor);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetFileSecurity(string path, uint fields, byte[] result, uint len, out uint size);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr address);

    public static void Set(string path, string sddl) {
        IntPtr descriptor;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1, out descriptor, IntPtr.Zero))
            throw new Win32Exception();
        try {
            // Write the DACL and disable inheritance for an exact fixture.
            if (!SetFileSecurity(path, 0x80000004u, descriptor)) throw new Win32Exception();
        } finally {
            LocalFree(descriptor);
        }
    }

    public static byte[] Read(string path) {
        uint size;
        GetFileSecurity(path, 5, null, 0, out size);
        if (size == 0) throw new Win32Exception();
        var buffer = new byte[size];
        if (!GetFileSecurity(path, 5, buffer, size, out size)) throw new Win32Exception();
        return buffer;
    }
}
'@

if ($Operation -eq 'Set') {
    [TestAcl]::Set($fixture, $Sddl)
    return
}

$descriptor = [Security.AccessControl.RawSecurityDescriptor]::new([TestAcl]::Read($fixture), 0)
$entries = if ($null -ne $descriptor.DiscretionaryAcl) {
    @($descriptor.DiscretionaryAcl | ForEach-Object {
        $bytes = [byte[]]::new($_.BinaryLength)
        $_.GetBinaryForm($bytes, 0)
        $account = $null
        try { $account = $_.SecurityIdentifier.Translate([Security.Principal.NTAccount]).Value }
        catch [Security.Principal.IdentityNotMappedException] { }
        [ordered]@{
            flags = [int]$_.AceFlags
            sid = $_.SecurityIdentifier.Value
            account = $account
            payload = [Convert]::ToBase64String($bytes, 4, $bytes.Length - 4)
        }
    })
} else { $null }
$result = [ordered]@{
    owner = $descriptor.Owner.Value
    protected = [bool]($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)
    entries = @($entries)
}
ConvertTo-Json -InputObject $result -Depth 4 -Compress
