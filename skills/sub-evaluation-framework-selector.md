---
name: sub-evaluation-framework-selector
description: Detect the dependency ecosystem, parse the manifest into a CycloneDX/SPDX-style SBOM, and select the scoring rubric for the audit.
---

## Role
Sub-skill of `opensource-dependency-risk-audit`. First stage of the harness:
intake, ecosystem detection, manifest parsing, SBOM construction, and rubric
selection. Implemented by `tools/sbom_builder.py` and `tools/schema.py`.

## Inputs
- `manifest_path`: path to a manifest file **or** a directory containing one.
- Optional `project_license` (SPDX id or expression).
- Outputs of any preceding intake conversation (user clarifications).

## Procedure
1. **Validate inputs.** If `manifest_path` is missing or unreadable, ask the
   user for it; do not proceed without a manifest.
2. **Detect ecosystem** via `sbom_builder.detect_ecosystem(path)`. Supported:
   npm (`package.json` / `package-lock.json`), PyPI (`requirements.txt` /
   `pyproject.toml` / `Pipfile`), Maven (`pom.xml`), Cargo (`Cargo.toml`),
   Go (`go.mod`). Detection uses filename + content sniffing.
3. **Parse the manifest** with the ecosystem-specific parser
   (`parse_package_json`, `parse_requirements`, `parse_pyproject`,
   `parse_pipfile`, `parse_pom`, `parse_cargo`, `parse_gomod`). Each returns a
   list of `schema.Dependency` with `name`, `version`, `is_direct`,
   `purl` (Package URL), `dependency_chain`, and `evidence`.
4. **Merge transitive dependencies** when a lockfile is co-located
   (e.g. `package-lock.json`); transitive deps are marked `is_direct=False`.
5. **Select the scoring rubric** -- the rubric is fixed by the governing
   frameworks (CVSS v3.1/v4.0 + OpenSSF Scorecard + SPDX + libyear) but the
   *ecosystem* determines which advisory feeds and registries are queried
   (see `sub-advisory-feed-updater`).
6. **Self-check** against the Quality Gate before returning control.

## Outputs
A structured SBOM: `List[Dependency]` plus a `framework_rubric` descriptor:
```
{
  "ecosystem": "npm|pypi|maven|cargo|go",
  "dependencies": [Dependency, ...],
  "rubric": "CVSS v3.1/v4.0 + OpenSSF Scorecard + SPDX + libyear",
  "assumptions": [...]
}
```

## Frameworks Referenced
- CycloneDX / SPDX SBOM standards (component shape, purl, cpe).
- OWASP Dependency-Check (ecosystem-to-feed mapping).
- Package URL spec (`pkg:<ecosystem>/<name>@<version>`).

## Tools
Read, Write, Bash (`tools.sbom_builder`).

## Quality Gate
- Output is schema-valid (every `Dependency` has name+version+ecosystem+purl).
- Every dependency carries at least one `evidence` string (provenance of the row).
- Ecosystem is one of the supported enum values; otherwise raise `ValueError`.
