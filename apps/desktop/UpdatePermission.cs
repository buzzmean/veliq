using Microsoft.Win32;
using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Veliq.Desktop;

internal static class UpdatePermission
{
    internal const string Enable = "--enable-auto-install", Disable = "--disable-auto-install";

    internal static async Task<bool> RequestAsync(bool enabled)
    {
        if (Environment.ProcessPath is not string executable) return false;
        using var process = Process.Start(new ProcessStartInfo(executable, enabled ? Enable : Disable)
        {
            UseShellExecute = true, Verb = "runas", WorkingDirectory = AppContext.BaseDirectory
        });
        if (process is null) return false;
        await process.WaitForExitAsync();
        return process.ExitCode == 0;
    }

    // Only Setup creates the policy. Never take ownership or repair an unknown ACL.
    internal static bool Apply(bool enabled)
    {
        try
        {
            using var user = WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator)) return false;
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = machine.OpenSubKey(@"SOFTWARE\VELIQ\ClubUpdates",
                RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryRights.ReadKey | RegistryRights.SetValue);
            if (key is null || !Trusted(key.GetAccessControl()) ||
                key.GetValueKind("Version") != RegistryValueKind.DWord || key.GetValue("Version") is not 1 ||
                key.GetValueKind("AutoInstall") != RegistryValueKind.DWord || key.GetValue("AutoInstall") is not (0 or 1))
                return false;
            int value = enabled ? 1 : 0;
            key.SetValue("AutoInstall", value, RegistryValueKind.DWord);
            key.Flush();
            return Equals(key.GetValue("AutoInstall"), value);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
        {
            return false;
        }
    }

    static bool Trusted(RegistrySecurity policy)
    {
        var required = new HashSet<string> { "S-1-5-18", "S-1-5-32-544" };
        if (!policy.AreAccessRulesProtected || policy.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner ||
            !required.Contains(owner.Value)) return false;
        foreach (RegistryAccessRule rule in policy.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if (rule.IsInherited || rule.AccessControlType != AccessControlType.Allow ||
                rule.RegistryRights != RegistryRights.FullControl || rule.PropagationFlags != PropagationFlags.None ||
                rule.InheritanceFlags is not (InheritanceFlags.None or InheritanceFlags.ContainerInherit) ||
                !required.Remove(rule.IdentityReference.Value)) return false;
        return required.Count == 0;
    }
}
