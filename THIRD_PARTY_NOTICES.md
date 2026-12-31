# Third-Party Notices

BlackSpyre is licensed under the **Apache License 2.0** (see [LICENSE](LICENSE)).
The Windows portable test package redistributes the following runtime components:

## Python Runtime
- **CPython 3.12** — Python Software Foundation License (PSF-2.0)

## Python Runtime Dependencies
- **pydantic** / **pydantic-core** — MIT License
- **annotated-types** / **annotated-doc** — MIT License
- **typing-extensions** / **typing-inspection** — PSF-2.0 / MIT License
- **PyYAML** — MIT License
- **protobuf** — BSD-3-Clause License
- **grpcio** — Apache License 2.0
- **pywin32** — Python Software Foundation License (PSF-2.0)
- **fastapi** — MIT License
- **starlette** — BSD-3-Clause License
- **anyio** — MIT License
- **idna** — BSD-3-Clause License
- **uvicorn** — BSD-3-Clause License
- **click** — BSD-3-Clause License
- **colorama** — BSD-3-Clause License
- **h11** — MIT License
- **opentelemetry-api** (if bundled transitively) — Apache License 2.0

## .NET & Desktop Runtime Dependencies
- **.NET 8 Runtime (self-contained win-x64)** — MIT License (Microsoft Corporation)
- **Microsoft.Web.WebView2** (`1.0.2903.40`) — Microsoft Software License Terms (WebView2 SDK)
- **Microsoft Edge WebView2 Evergreen Runtime** — Separate OS/Microsoft component (not redistributed inside BlackSpyre)

## Frontend Compiled Runtime Dependencies (`ui/dist`)
- **react** / **react-dom** (`19.x`) — MIT License
- **cytoscape** (`3.35.x`) — MIT License

Exact installed versions and package coordinates are generated into `licenses/sbom.cyclonedx.json` during each build.
