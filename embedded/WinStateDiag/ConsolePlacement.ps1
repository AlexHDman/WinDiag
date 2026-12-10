$position = @"
using System;
using System.Runtime.InteropServices;
public static class WinDiagConsolePlacement {
    [DllImport("kernel32.dll")] static extern IntPtr GetConsoleWindow();
    [DllImport("kernel32.dll")] static extern uint GetConsoleProcessList(uint[] ids, uint capacity);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] static extern bool MoveWindow(IntPtr hwnd, int x, int y, int w, int h, bool paint);
    public static bool Apply(uint pid, int x, int y, int w, int h) {
        var ids = new uint[2];
        if (GetConsoleProcessList(ids, (uint)ids.Length) != 1 || ids[0] != pid) return false;
        var window = GetConsoleWindow();
        return window != IntPtr.Zero && IsWindowVisible(window) && MoveWindow(window, x, y, w, h, true);
    }
}
"@
try {
    Add-Type -TypeDefinition $position -ErrorAction Stop
    if (-not [WinDiagConsolePlacement]::Apply([uint32]$PID, __X__, __Y__, __W__, __H__)) {
        Write-Verbose -Verbose 'WinDiag: this console host does not expose an owned visible window.'
    }
} catch {
    Write-Verbose -Verbose 'WinDiag: console placement unavailable.'
}
Remove-Variable position -ErrorAction SilentlyContinue
