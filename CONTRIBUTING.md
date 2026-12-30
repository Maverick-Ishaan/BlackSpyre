# Contributing to BlackSpyre

Thank you for your interest in BlackSpyre! BlackSpyre is a **strictly defensive**, Windows-first adaptive cyber-defense platform. Please read these guidelines before opening an issue or pull request.

## Defensive-Only Contribution Policy

BlackSpyre accepts **defensive telemetry, detection, correlation, risk, deception, investigation, evidence, and safe-simulation** contributions only.

### Prohibited Contributions

The following are strictly prohibited and will be rejected immediately:
- Malware, droppers, loaders, or destructive payloads
- Credential theft, dumping, or usable fake credentials/tokens/keys in deception or fixtures
- Exploitation payloads, weaponized PoCs, or offensive tooling
- Hack-back mechanisms or outbound callbacks to attacker infrastructure
- Uncontrolled offensive or containment automation
- Arbitrary shell/PowerShell execution primitives in Core, API, rules, or response modules

All testing and validation scenarios must use **harmless, sanitized, self-owned local resources**.

## Development Setup

Prerequisites: Windows 10/11 (x64), Python 3.12+, Node.js 22+ (`npm`).

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[grpc,windows,api,dev]"
npm --prefix ui install
npm --prefix ui run build
```

Verify configuration and host prerequisites (read-only):

```powershell
.\.venv\Scripts\blackspyre.exe preflight
.\.venv\Scripts\blackspyre.exe config-check
```

## Architecture Boundaries

Changes must respect BlackSpyre's layered boundaries, enforced automatically by `tests/contract/test_architecture_boundaries.py`:

- `src/blackspyre/domain/` — Pure immutable Pydantic models only (no DB, network, OS, or UI imports).
- `src/blackspyre/ports/` — Abstract protocols/ABCs only.
- `src/blackspyre/core/storage/` — Sole package permitted to import `sqlite3`.
- `src/blackspyre/core/{normalize,detection,graph,correlation,trust,deception,incidents,evidence,response}/` — Deterministic engines; no arbitrary dynamic code execution (`eval`, `exec`, `pickle`, `shell=True`).
- `proto/` & `src/blackspyre/contracts/proto/` — Never hand-edit generated stubs; regenerate via `python -m blackspyre.tools.codegen_proto`.
- `ui/openapi.json` & `ui/src/api/generated/schema.ts` — Regenerate when API DTOs change (`python -m blackspyre.api.openapi_export`).
- `SIMULATE_ONLY` and `LIVE` vs `LAB_REPLAY` origin isolation must never be weakened.
- Do not modify frozen `SPEC.md` without an explicit architecture revision proposal.

## Coding Standards

- **Python:** Ruff lint + format (line length `100`, Python 3.12), `mypy --strict`, full type annotations in `src/`.
- **TypeScript / React:** Strict TypeScript, ESLint, Prettier, no `dangerouslySetInnerHTML`, no credentials in `localStorage`.
- **Secrets & Privacy:** Never commit tokens, `.env` files, real usernames, personal paths, unredacted event logs, or runtime databases.

## Detection & Correlation Rule Guidelines

Rules in `config/rules/atomic/` and `config/rules/correlation/` are pure declarative YAML data:
- Include unique stable `id`, explicit `version`, clear `description`, `severity`, `confidence`, `false_positives`, and verified offline MITRE ATT&CK references.
- Use only supported bounded operators (never dynamic expressions or arbitrary code).
- Provide **both positive and benign non-match fixtures** in unit/golden tests to verify false-positive behavior.
- Deception atomic rules must require `deception.suppressed == false`.

## Required Verification Before Opening a PR

```powershell
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m blackspyre.tools.codegen_proto --check
.\.venv\Scripts\python.exe -m blackspyre.api.openapi_export --check
.\.venv\Scripts\ruff.exe check src tests
.\.venv\Scripts\ruff.exe format --check src tests
.\.venv\Scripts\mypy.exe
.\.venv\Scripts\pytest.exe -m "unit or contract or integration or golden or resilience"
npm --prefix ui run typecheck
npm --prefix ui run lint
npm --prefix ui run format:check
npm --prefix ui test
npm --prefix ui run build
npm --prefix ui audit --audit-level=moderate
```

*(Note: On Windows with Vitest 4.1.12, run `npm --prefix ui test` from an uppercase drive-letter path, e.g. `D:\...`.)*

## Pull Request Expectations

1. Keep PRs focused on a single cohesive change.
2. Explain **why** the change is needed, its security/privilege impact, and how it was tested.
3. Include tests for new behavior and bug fixes — never weaken existing security checks or boundary tests to make CI pass.
4. Keep claims honest and measured; update relevant documentation when behavior changes.
