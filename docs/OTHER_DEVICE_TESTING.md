# Trusted Other-Device Testing Procedure (`v0.3.0` Test Build)

Use this checklist when testing the BlackSpyre **portable test package** (or future test installer) on a friend's or secondary Windows device.

> **Mandatory Safety Rule:** Obtain **explicit permission** from the device owner before installing or running BlackSpyre. Test **only benign activity**. Do **not** run malware, exploit payloads, credential-access simulations, or destructive commands. BlackSpyre `v0.3.0` operates strictly in **`MONITORING` / `SIMULATE_ONLY`** mode and performs **zero real containment**.

## Supported Target Environment
- Windows 10 (22H2+) or Windows 11, x64
- Microsoft Edge WebView2 Evergreen Runtime (pre-installed on Windows 11 / updated Windows 10)
- **NOT required:** Python, Node.js, npm, Git, `.NET Runtime`, `.NET SDK`, Visual Studio, Administrator privileges

## Test Procedure
1. **Verify integrity:** Confirm the copied package/archive matches the SHA-256 checksum provided by the builder and inspect `manifest.sha256.json`.
2. **Place cleanly:** Extract/copy `BlackSpyre-0.3.0-win-x64-test\` to a standard non-repo folder (e.g., `C:\BlackSpyreTest\`).
3. **First launch:** Double-click `BlackSpyre.exe` (standard user — **no Run as Administrator**).
   - SmartScreen note: If warned because this is an unsigned test build, do not disable SmartScreen globally.
4. **Verify first run:**
   - No PowerShell/console window stays visible.
   - Calm splash screen transitions automatically to **Protection Center**.
   - Zero manual tokens or YAML editing required.
5. **Check Protection Center & Advanced SOC:**
   - Confirm Protection state (expect `LIMITED` / *"protected with limited visibility"* if optional Sysmon is not installed).
   - Confirm `Automatic containment` reads **`NOT ENABLED`**.
   - Open **Diagnostics** and confirm calm wording (*"BlackSpyre is healthy with limited visibility."* when only optional Sysmon is absent).
   - Switch to **Advanced / SOC Console** and confirm default origin is **`LIVE Only`**.
6. **Benign activity check:** Browse normally, open a harmless app, or create/delete a temp text file in a folder you explicitly added under *Protected locations*. Confirm events appear honestly (no malware/attack scares).
7. **Tray & single instance:**
   - Close window (`X`) → minimizes to tray with *"BlackSpyre is still running"* notice.
   - Launch `BlackSpyre.exe` a second time → focuses existing window (no duplicate).
8. **Clean exit:** Right-click tray icon → **Exit BlackSpyre** → confirm dialog → verify no `BlackSpyre.exe` or `python.exe` remains in Task Manager.
9. **Cleanup:**
   - Delete `C:\BlackSpyreTest\`.
   - Optionally delete `%LOCALAPPDATA%\BlackSpyre\` to remove local DB, logs, settings, and DPAPI secrets.
   - Confirm no unrelated files were touched.

## Data & Privacy Handling
- All telemetry stays **locally** on the test device (`%LOCALAPPDATA%\BlackSpyre\`).
- **Do not** share raw SQLite DBs, `secrets\`, DPAPI blobs, or personal command-line logs. Share only the sanitized summary below.

## Results Template
| Field | Value |
| --- | --- |
| Windows version / build | |
| CPU / RAM | |
| Install / extract result | PASS / FAIL |
| First-run startup time (s) | |
| Protection state shown | |
| Diagnostics headline | |
| Sysmon available? | YES / NO |
| Telemetry collectors healthy? | |
| Approx. LIVE events observed | |
| Dropped events | |
| Approx. RAM / CPU idle | |
| Errors noticed | |
| Tray / single-instance / exit | PASS / FAIL |
| Cleanup result | PASS / FAIL |
