# Starts a process whose outgoing network authentication uses the given account of the test realm, while it
# keeps running as the local user (CreateProcessWithLogonW with LOGON_NETCREDENTIALS_ONLY, as "runas /netonly").
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class NetOnly {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFO {
        public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CreateProcessWithLogonW(string user, string domain, string password, int logonFlags,
        string application, System.Text.StringBuilder commandLine, int creationFlags, IntPtr environment,
        string directory, ref STARTUPINFO startup, out PROCESS_INFORMATION info);

    public static int Start(string user, string domain, string password, string commandLine, string directory) {
        var startup = new STARTUPINFO();
        startup.cb = Marshal.SizeOf(typeof(STARTUPINFO));
        PROCESS_INFORMATION info;
        if (!CreateProcessWithLogonW(user, domain, password, 2, null, new System.Text.StringBuilder(commandLine), 0,
                IntPtr.Zero, directory, ref startup, out info)) {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        return info.dwProcessId;
    }
}
'@

function Start-NetOnly([string]$User, [string]$Realm, [string]$Password, [string]$CommandLine) {
    [NetOnly]::Start($User, $Realm, $Password, $CommandLine, $env:RUNNER_TEMP)
}
