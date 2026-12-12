param(
    [Parameter(Mandatory)][string]$Root,
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][ValidateSet('Set', 'Read', 'Snapshot')][string]$Operation,
    [string]$Sddl
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$rootPath = [IO.Path]::GetFullPath($Root)
$fixture = [IO.Path]::GetFullPath($Path)
if (!$fixture.StartsWith($rootPath + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The path must be a child of the test fixture root'
}
if ((Get-Item -LiteralPath $fixture -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'The ACL helper only accepts ordinary fixture objects'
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

$bytes = [TestAcl]::Read($fixture)
$descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($bytes, 0)
if ($Operation -eq 'Snapshot') {
    $descriptor.GetSddlForm([Security.AccessControl.AccessControlSections]::Access)
    return
}

function ResolveAccount([Security.Principal.SecurityIdentifier]$Identity) {
    try { $Identity.Translate([Security.Principal.NTAccount]).Value }
    catch [Security.Principal.IdentityNotMappedException] { $null }
}

$entries = if ($null -ne $descriptor.DiscretionaryAcl) {
    # OffsetDacl is the last 32-bit offset in a self-relative security descriptor.
    # The ACL header is eight bytes; each ACE header starts with type, flags and size.
    $offset = [BitConverter]::ToUInt32($bytes, 16) + 8
    foreach ($entry in $descriptor.DiscretionaryAcl) {
        $size = [BitConverter]::ToUInt16($bytes, $offset + 2)
        [ordered]@{
            flags = [int]$entry.AceFlags
            sid = $entry.SecurityIdentifier.Value
            account = ResolveAccount $entry.SecurityIdentifier
            payload = [Convert]::ToBase64String($bytes, $offset + 4, $size - 4)
        }
        $offset += $size
    }
} else { $null }
$result = [ordered]@{
    owner = $descriptor.Owner.Value
    ownerAccount = ResolveAccount $descriptor.Owner
    protected = [bool]($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)
    autoInherited = [bool]($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclAutoInherited)
    entries = @($entries)
}
ConvertTo-Json -InputObject $result -Depth 4 -Compress
