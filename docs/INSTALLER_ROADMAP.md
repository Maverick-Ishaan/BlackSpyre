# BlackSpyre Windows Installer Roadmap

Only proceed to installer compilation **after** the portable test package (`portable-output/BlackSpyre-0.3.0-win-x64-test/`) passes clean-location verification.

## Technology Evaluation

| Criterion | Inno Setup 6 | WiX Toolset v4/v5 (MSI) | MSIX |
| --- | --- | --- | --- |
| **Per-user (no Admin) install** | **Excellent** (`PrivilegesRequired=lowest`) | Good | Good |
| **Per-machine + Windows Services** | Fair | **Best-in-class** (native SCM tables) | Limited for custom unprivileged services |
| **Enterprise GPO/Intune deployment** | Fair | **Best-in-class** (native MSI) | Good |
| **Upgrade & data-preservation UX** | **Simple & clean** (`[Code]` prompt) | Strong (major upgrade rules) | Automatic container data |
| **Uninstall user-data prompt** | **Built-in Pascal prompt** (default Keep) | Custom action required | Removes app container |
| **Code signing (Authenticode)** | Native (`signtool` integration) | Native | Required (strict signing) |
| **Build complexity** | **Very low** (single `.iss` file) | Moderate–high (XML + Burn bundle) | Moderate |

## Recommendation

1. **For v0.3.x test & early per-user desktop distribution:** **Inno Setup 6** (`installer/BlackSpyre.iss`, `scripts/build_installer.ps1`) — simple, transparent, per-user (`PrivilegesRequired=lowest`, zero elevation needed!), clean LZMA2 compression, Start Menu + optional Desktop shortcut, upgrade preserves `%LOCALAPPDATA%\BlackSpyre\`, uninstall explicitly offers optional data removal (default **No / Keep**).
2. **For future v0.4+ Windows Service / enterprise deployment:** Migrate to **WiX Toolset v4/v5 (MSI)** when registering `BlackSpyreSensor` and `BlackSpyreCore` Windows Services under dedicated virtual accounts with strict `%ProgramData%` NTFS ACLs.

## Prerequisites & Current Build Status

- **Inno Setup 6 (`iscc.exe`) is NOT currently installed** on this development machine.
- Per policy, no system-wide installer tool is downloaded/installed without explicit approval.
- Official install command once approved:
  ```powershell
  winget install --id JRSoftware.InnoSetup --exact --source winget
  ```
- Then build with:
  ```powershell
  .\scripts\build_installer.ps1
  ```

## Safety Invariants for Installer

- Never bundle secrets, DPAPI blobs, DBs, logs, or demo tokens.
- Never install Sysmon automatically.
- Never add Microsoft Defender or firewall exclusions.
- Never disable OS security features.
- Do not distribute an unsigned installer as production security software.
- Future rollback: preserve previous DB backup before applying schema migrations on upgrade.
