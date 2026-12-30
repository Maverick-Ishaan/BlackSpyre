# Public Release Checklist — BlackSpyre `v0.1.0`

Use this checklist before publishing BlackSpyre `v0.1.0` to a public GitHub repository. All Git and GitHub publication steps are intentionally left unchecked.

## Code, Security & Hygiene (Pre-Git)

- [x] `SPEC.md` frozen and unmodified
- [x] Repository inventoried and temporary runtime artifacts excluded
- [x] `.gitignore` hardened for secrets, DBs, WAL/SHM, spools, deception runtime, exports, and local overrides
- [x] Apache License 2.0 (`Apache-2.0`, `Copyright 2026 Ishaan Singh`) selected and added as `LICENSE`
- [x] `IMPLEMENTATION_PLAN.md` public-review decision complete (retained locally, excluded in `.gitignore`)
- [x] Secret and privacy audit passed (zero real credentials, keys, emails, personal usernames, or non-RFC IPs)
- [x] All 10 public screenshots captured (`docs/screenshots/01-overview.png` … `10-response-center.png`)
- [x] Screenshot privacy review complete (`07-deception.png` recaptured with username-free temp root)
- [x] `README.md` product-tour screenshot section and `Apache-2.0` license section complete
- [x] Python dependency audit passed (`pip check`: no broken requirements)
- [x] Frontend dependency audit passed (`npm audit`: `0` vulnerabilities)
- [x] Automated verification baseline green (`pytest`, `ruff`, `mypy --strict`, Protobuf, OpenAPI, Vitest, ESLint, Prettier, Vite build)
- [x] 30-minute continuous dual-process bounded soak passed (`0` errors, `0` dropped events, `985` graph TTL evictions)
- [x] `README.md`, `ARCHITECTURE.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `LIMITATIONS.md`, and `docs/releases/v0.1.0.md` reviewed and consistent
- [x] `blackspyre demo --port 8443` smoke-tested (`LAB / REPLAY | SIMULATION ONLY`)
- [x] CI workflow updated to match `npm` / `ui/package-lock.json` and full verification markers
- [ ] **Optional:** Decide whether to exclude `docs/M0_DEVELOPMENT.md` (historical bootstrap doc) and whether to add `CODE_OF_CONDUCT.md`

## Git & GitHub Publication (Not Yet Performed)

- [ ] Initialize local Git repository (`git init -b main`)
- [ ] Inspect `git status` and staged file list to confirm `.venv/`, `node_modules/`, caches, `IMPLEMENTATION_PLAN.md`, DBs, and secrets are ignored
- [ ] Create initial commit for `v0.1.0`
- [ ] Create public GitHub repository named `BlackSpyre`
- [ ] Configure GitHub About description, topics, and enable GitHub Security Advisories
- [ ] Push `main` branch and verify GitHub Actions CI passes on Windows + Ubuntu
- [ ] Create annotated tag `v0.1.0` and push tag
- [ ] Publish GitHub Release `v0.1.0` using `docs/releases/v0.1.0.md`
