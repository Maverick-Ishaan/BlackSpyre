# Dynamic Active Risk Engine

BlackSpyre separates **short-lived active threat risk** (`0.00–100.00`) from long-lived baseline reputation (not yet learned in MVP). Absence of suspicious evidence never counts as proof of safety.

## Immutable Evidence Ledger

Rather than mutating a scalar score in place, BlackSpyre persists immutable `RiskEvidenceDelta` rows (`risk_deltas` table) capturing:
- Source type (`atomic_finding`, `correlation_finding`, `duplicate_suppression`, `diminishing_returns`, `diversity_bonus`, `propagation`, `host_aggregation`)
- Raw weight, adjusted weight, confidence multiplier, diminishing factor, half-life decay class, propagation edge/hop, config version/hash, and `origin_mode`.

## Scoring Mechanics (`config/default/scoring.yaml`)

- **Exponential Time Decay:** Distinct half-lives per class (`process`: 60m, `network`: 45m, `file`: 30m, `registry`: 180m, `dns`: 30m, `winevent`: 20m, `deception`: 90m, `correlation`: 120m).
- **Duplicate Suppression:** Identical `(event_id, rule_id)` contributes zero extra risk and logs a `DUPLICATE_SUPPRESSION` delta.
- **Diminishing Returns:** Repeated equivalent rules scale by `0.5^repeat_index`.
- **Diversity Bonus:** Corroborating independent behavior classes add `+8.0` capped at `+24.0`.
- **Cycle-Safe Bounded Propagation:** Propagates along `SPAWNED` (child → parent, `0.6`) and `OBSERVED_ON` (entity → host, `host_aggregation_weight: 0.35`) up to `max_hop_depth: 3` with per-hop attenuation `0.5`, cap `35.0`, and visited-set cycle protection.
- **Risk Bands:** `Informational` (`0–19.99`), `Elevated` (`20–39.99`), `Suspicious` (`40–64.99`), `High` (`65–84.99`), `Critical` (`85–100.0`).
- **Policy Separation:** A high risk score **never** directly authorizes disruptive response actions.
