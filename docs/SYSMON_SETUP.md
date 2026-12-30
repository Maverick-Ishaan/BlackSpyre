# Optional Manual Sysmon Setup Guide

BlackSpyre **never** installs Sysmon or elevates privileges automatically. On hosts where Sysmon is not installed, `SysmonCollector` degrades gracefully and `blackspyre preflight` reports a `WARN` with remediation steps.

## Optional Manual Deployment

1. Download Sysmon from Microsoft Sysinternals.
2. Review [config/sysmon/blackspyre-sysmon.xml](../config/sysmon/blackspyre-sysmon.xml).
3. Install manually from an elevated prompt:
   ```powershell
   Sysmon64.exe -accepteula -i config\sysmon\blackspyre-sysmon.xml
   ```
4. Grant read-only access to the `Event Log Readers` group on `Microsoft-Windows-Sysmon/Operational` so the BlackSpyre Sensor runs **without** Administrator privileges:
   ```powershell
   wevtutil sl Microsoft-Windows-Sysmon/Operational /ca:O:BAG:SYD:(A;;0x1;;;SY)(A;;0x5;;;BA)(A;;0x1;;;S-1-5-32-573)
   ```
5. Verify read-only access using:
   ```powershell
   blackspyre doctor sysmon
   ```
   (or `blackspyre preflight`)
