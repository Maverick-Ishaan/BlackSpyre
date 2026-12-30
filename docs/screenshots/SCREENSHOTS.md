# Public Screenshot Gallery (`v0.1.0`)

All 10 screenshots were captured from the isolated, deterministic **`LAB / REPLAY | SIMULATION ONLY`** demo (`blackspyre demo --port 8443`) at `1440×900` desktop resolution and visually audited for privacy and cleanliness.

## Gallery

### 01 — Overview
![Overview](01-overview.png)

### 02 — Live Activity
![Live Activity](02-live-activity.png)

### 03 — Atomic Finding `WHY`
![Finding WHY](03-finding-why.png)

### 04 — Correlation `WHY`
![Correlation WHY](04-correlation.png)

### 05 — Causal Investigation Graph (Cytoscape.js)
![Causal Graph](05-causal-graph.png)

### 06 — Entity Risk `WHY` Ledger
![Risk WHY](06-risk-why.png)

### 07 — Benign Deception Layer
![Deception](07-deception.png)

*(Recaptured using a username-free temporary root directory so no local Windows username appears.)*

### 08 — Incident Investigation & SHA-256 Audit Chain
![Incident Investigation](08-incident.png)

### 09 — Evidence Export & Standalone Verification
![Evidence Verification](09-evidence-verification.png)

### 10 — Response Center (`SIMULATION ONLY`)
![Response Center](10-response-center.png)

## Privacy Audit Checklist

- [x] Zero terminal output or ephemeral login tokens visible
- [x] Zero local Windows usernames or personal filesystem paths visible
- [x] Zero browser bookmarks, tabs, profile avatars, or extensions visible
- [x] Zero non-BlackSpyre desktop or assistant UI chrome visible
- [x] `LAB / REPLAY` and `SIMULATION ONLY` indicators visibly retained
- [x] All filenames match `01-overview.png` … `10-response-center.png`

## Reproducing Screenshots

```powershell
npm --prefix ui run build
$env:TEMP = "D:\bs_demo_tmp"; $env:TMP = "D:\bs_demo_tmp"
.\.venv\Scripts\blackspyre.exe demo --port 8443
```

Stop with `Ctrl+C` and remove the temporary folder when finished.
