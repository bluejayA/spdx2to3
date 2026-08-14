# spdx2to3

Convert **SPDX 2.x** JSON SBOMs into spec-compliant **SPDX 3.0.1** JSON-LD.

`spdx2to3` builds the output by constructing objects from the official
[`spdx-python-model`](https://github.com/spdx/spdx-python-model) (shacl2code-generated)
`v3_0_1` bindings, then serializing them with the canonical SPDX 3.0.1 context.
Because the model bindings validate node kinds, types and cardinalities on both
serialization and deserialization, **the output is correct by construction** —
not hand-rolled JSON that merely looks like SPDX 3.0.

It was built to upgrade the SPDX SBOMs that container registries and scanners
(e.g. **Trivy** / **Harbor**) emit as SPDX 2.3, but it works on any conforming
SPDX 2.x JSON document.

## Why this exists

SPDX 3.0 is a ground-up redesign: a JSON-LD graph (`@context` + `@graph`) with a
profile-based class model, not the flat `packages` / `relationships` arrays of
2.x. As of writing, most scanners still emit SPDX 2.3 and general-purpose
2.x→3.0 converters are scarce or stuck on pre-release drafts. `spdx2to3` targets
the **finalized SPDX 3.0.1** model.

## Install

```bash
# with uv (recommended)
uv tool install spdx2to3

# or from source
git clone https://github.com/bluejayA/spdx2to3
cd spdx2to3
uv sync
```

## Usage

### CLI

```bash
spdx2to3 input.spdx2.json output.spdx3.json
```

Options:

| flag | description |
|------|-------------|
| `--sbom-type` | `software_SbomType` for the produced SBOM: `analyzed` (default), `build`, `deployed`, `design`, `runtime`, `source` |
| `--compact` | emit compact single-line JSON instead of pretty-printed |
| `--quiet` | suppress the summary report on stderr |

### Library

```python
import json
from spdx2to3 import convert, serialize, convert_file

# one-shot file conversion
stats = convert_file("in.spdx2.json", "out.spdx3.json")
print(stats.packages, stats.purls)

# or work with the object set directly
src = json.load(open("in.spdx2.json"))
objset, stats = convert(src)
text = serialize(objset, pretty=True)
```

## What gets mapped

| SPDX 2.x | SPDX 3.0.1 |
|----------|------------|
| document | `SpdxDocument` wrapping a `software_Sbom` (root) |
| `creationInfo.creators` | `CreationInfo.createdBy` (Agents) / `createdUsing` (Tools) |
| `packages[]` | `software_Package` |
| `files[]` | `software_File` |
| `versionInfo` / `sourceInfo` / `downloadLocation` / `homepage` | `software_packageVersion` / `software_sourceInfo` / `software_downloadLocation` / `software_homePage` |
| `primaryPackagePurpose` | `software_primaryPurpose` |
| `attributionTexts` | `software_attributionText` |
| PURL in `externalRefs` | `software_packageUrl` |
| `checksums[]` | `verifiedUsing` → `Hash` |
| `licenseDeclared` / `licenseConcluded` | `hasDeclaredLicense` / `hasConcludedLicense` relationships to `simplelicensing_LicenseExpression` |
| `supplier` | `suppliedBy` (Agent) |
| `relationships[]` (`CONTAINS`, `DESCRIBES`, `DEPENDS_ON`, …) | `Relationship` |

### Design notes

- Placeholder values (`NONE`, `NOASSERTION`) are **omitted** rather than
  emitted as empty strings, matching SPDX 3.0 semantics (absence = no assertion).
- License expressions are **deduplicated** into shared elements.
- All element identifiers are namespaced IRIs derived from the source
  `documentNamespace`.
- The conversion is **additive-faithful**: it will not invent data (e.g. hashes
  or licenses) the source SBOM did not contain.

## Examples

The [`examples/`](examples/) directory contains synthetic SBOMs (no real data)
and their converted output:

| input | shape | exercises |
|-------|-------|-----------|
| [`sample.spdx2.3.json`](examples/sample.spdx2.3.json) → [`sample.spdx3.0.1.json`](examples/sample.spdx3.0.1.json) | small Go app image (4 pkgs) | PURLs, purposes, MIT/Apache licenses |
| [`sample2.spdx2.3.json`](examples/sample2.spdx2.3.json) → [`sample2.spdx3.0.1.json`](examples/sample2.spdx3.0.1.json) | Python/Alpine image (16 pkgs) | SHA1 checksums, apk + PyPI ecosystems, compound license expressions |

## Development

```bash
uv sync
uv run pytest
```

Tests convert the example SBOM and then **deserialize the result through the
official SPDX 3.0.1 bindings**, so they validate against the schema, not just
against expected counts.

## License

[Apache-2.0](LICENSE)
