# Benign False-Positive Baseline

Measured unprivileged against genuine Windows Event Log activity on the reference Windows 11 host (Build 26300, Python 3.12.9). No unrelated private file contents were collected.

## Sample & Measurements

| Metric | Value |
| --- | --- |
| Source channels | Windows `Application` + `System` (50 most recent records each) |
| Total canonical events ingested | `100` |
| Atomic findings generated | `50` |
| Findings by rule | `bs.win.eventlog.dcom_10016`: `50` |
| Findings by severity | `informational`: `50` (`0` low, `0` medium, `0` high, `0` critical) |
| Correlations generated | `0` |
| Incidents promoted | `0` |
| Deception interactions | `0` |

## Classification

- **`bs.win.eventlog.dcom_10016` (50 hits, `informational`):** Classified as **TRUE expected benign indicator**. Windows Event ID 10016 (DistributedCOM permission notice) is a well-known normal background OS event included specifically to verify real unprivileged Event Log ingestion and rule matching without inflating risk or promoting incidents.
- **Correlations / Incidents / Deception:** Zero false positives across the 100-event benign window.

No rules were tuned down merely to force zero findings; informational OS noise stays visibly classified while incident promotion gates remain clean.
