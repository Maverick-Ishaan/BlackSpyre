# BlackSpyre Code Signing & SmartScreen Guide

**Current status:** Portable test builds and test installers produced during `v0.3.0` engineering are **UNSIGNED**. No fabricated, self-signed, or untrusted certificates are used.

## Microsoft Defender SmartScreen

Unsigned Windows executables and installers may display a **"Windows protected your PC"** SmartScreen reputation warning on other devices.

- This is normal for new unsigned developer test builds.
- **Do NOT bypass, weaken, or instruct users to disable SmartScreen or Defender.**
- On trusted test machines with explicit owner consent, testers should verify the build's SHA-256 hash against the published `manifest.sha256.json` before proceeding.

## Production Signing Requirements (Authenticode)

Before any public production binary distribution:

1. **Certificate Options:**
   - **Azure Trusted Signing** *(recommended modern Microsoft path for individual/org developers — HSM-backed, affordable, instant SmartScreen trust buildup)*
   - **OV Authenticode Certificate** (hardware token / cloud HSM; builds SmartScreen reputation over downloads)
   - **EV Authenticode Certificate** (hardware token / cloud HSM; higher initial assurance, stricter identity vetting)
2. **What to Sign:**
   - `BlackSpyre.exe` and `BlackSpyre.dll`
   - Any custom BlackSpyre native DLLs/EXEs
   - Final `BlackSpyreSetup-<version>-win-x64.exe` / `.msi`
   - Always use **SHA-256 digest** (`/fd SHA256`) and an **RFC 3161 timestamp server** (`/tr <ts-url> /td SHA256`) so signatures remain valid after certificate expiration.
3. **Private-Key Protection:**
   - **Never** commit `.pfx`, `.p12`, `.key`, or certificate passwords to Git.
   - Use hardware tokens, Azure Key Vault, or Azure Trusted Signing in CI.
4. **CI Signing Integration (Future):**
   - Trigger signing strictly on protected release tags with manual approval gates.
   - Verify signatures post-build with `signtool verify /pa /v`.
   - Publish checksums (`SHA256SUMS.txt`) alongside signed releases.
