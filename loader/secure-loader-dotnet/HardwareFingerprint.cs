using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace RageAuth.SecureLoader;

public static class HardwareFingerprint
{
    public static string Create(string apiKey, string? salt)
    {
        var machineGuid = ReadMachineGuid();
        var sid = WindowsIdentity.GetCurrent()?.User?.Value ?? Environment.UserName;
        var material = $"rageauth-loader-v1|{apiKey}|{machineGuid}|{sid}|{salt ?? ""}";
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(material));
        return "hw_" + Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static string ReadMachineGuid()
    {
        if (OperatingSystem.IsWindows())
        {
            var value = Registry.GetValue(
                @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography",
                "MachineGuid",
                null);

            if (value is string machineGuid && !string.IsNullOrWhiteSpace(machineGuid))
            {
                return machineGuid;
            }
        }

        return $"{Environment.MachineName}|{Environment.ProcessorCount}";
    }
}
