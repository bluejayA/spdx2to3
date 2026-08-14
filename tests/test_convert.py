"""Round-trip and content tests for the SPDX 2.x -> 3.0.1 converter.

These tests build the conversion in-memory and then deserialize the produced
JSON-LD through the *same official model bindings*, which validates node kinds,
types and cardinalities -- i.e. the output is checked against the SPDX 3.0.1
schema, not just against our own expectations.
"""
import io
import json
from pathlib import Path

import pytest
from spdx_python_model import v3_0_1 as m

from spdx2to3 import convert, serialize

EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples"
EXAMPLE = EXAMPLES_DIR / "sample.spdx2.3.json"
ALL_EXAMPLES = sorted(EXAMPLES_DIR.glob("*.spdx2.3.json"))


@pytest.fixture(scope="module")
def source() -> dict:
    return json.loads(EXAMPLE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def converted(source):
    objset, stats = convert(source)
    text = serialize(objset, pretty=True)
    return objset, stats, text


def test_context_and_graph(converted):
    _, _, text = converted
    doc = json.loads(text)
    assert doc["@context"] == "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
    assert isinstance(doc["@graph"], list) and doc["@graph"]


def test_official_deserialization_validates(converted):
    # Deserializing through the official bindings validates the SPDX 3.0.1 schema.
    _, _, text = converted
    objset = m.SHACLObjectSet()
    m.JSONLDDeserializer().read(io.StringIO(text), objset)
    objs = list(objset.objects)
    assert any(isinstance(o, m.SpdxDocument) for o in objs)
    assert any(isinstance(o, m.software_Sbom) for o in objs)


def test_package_and_purl_counts_match_source(converted, source):
    _, stats, text = converted
    src_pkgs = source["packages"]
    src_purls = sum(
        1 for p in src_pkgs
        for e in p.get("externalRefs", []) if e.get("referenceType") == "purl"
    )
    doc = json.loads(text)
    out_pkgs = [e for e in doc["@graph"] if e.get("type") == "software_Package"]
    out_purls = [e for e in out_pkgs if e.get("software_packageUrl")]
    assert len(out_pkgs) == len(src_pkgs) == stats.packages
    assert len(out_purls) == src_purls == stats.purls


def test_every_element_has_creation_info(converted):
    objset, _, _ = converted
    for obj in objset.objects:
        if isinstance(obj, m.Element):
            assert obj.creationInfo, f"missing creationInfo: {obj.spdxId}"


def test_spec_version_is_301(converted):
    objset, _, _ = converted
    versions = {
        obj.creationInfo.specVersion
        for obj in objset.objects
        if isinstance(getattr(obj, "creationInfo", None), m.CreationInfo)
    }
    assert versions == {"3.0.1"}


def test_licenses_and_checksums_preserved(converted):
    objset, stats, text = converted
    doc = json.loads(text)
    exprs = {
        e["simplelicensing_licenseExpression"]
        for e in doc["@graph"]
        if e.get("type") == "simplelicensing_LicenseExpression"
    }
    assert {"MIT", "Apache-2.0"} <= exprs
    # one SHA256 checksum in the sample -> one Hash on a package
    assert stats.checksums == 1
    hashes = [e for e in doc["@graph"]
              if e.get("type") == "software_Package" and e.get("verifiedUsing")]
    assert hashes


def test_no_warnings_on_clean_input(converted):
    _, stats, _ = converted
    assert stats.warnings == {}


@pytest.mark.parametrize("example", ALL_EXAMPLES, ids=lambda p: p.name)
def test_every_example_converts_and_validates(example):
    """Every bundled example must convert, deserialize through the official
    bindings, and preserve package/PURL/checksum counts with a valid graph."""
    src = json.loads(example.read_text(encoding="utf-8"))
    objset, stats = convert(src)
    text = serialize(objset)
    graph = json.loads(text)["@graph"]
    assert json.loads(text)["@context"] == "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"

    # deserialization validates against the SPDX 3.0.1 schema
    ds = m.SHACLObjectSet()
    m.JSONLDDeserializer().read(io.StringIO(text), ds)

    uniq_src_ids = len({p["SPDXID"] for p in src["packages"]})
    pkg_ids = [e["spdxId"] for e in graph if e.get("type") == "software_Package"]
    assert len(pkg_ids) == len(set(pkg_ids)) == uniq_src_ids == stats.packages

    src_purls = len({
        e.get("referenceLocator") for p in src["packages"]
        for e in p.get("externalRefs", []) if e.get("referenceType") == "purl"
    })
    assert stats.purls == src_purls

    src_hashes = sum(len(p.get("checksums", [])) for p in src["packages"])
    assert stats.checksums == src_hashes


def test_duplicate_spdxid_is_deduplicated(source):
    # Some scanners (e.g. Trivy) can emit the same package twice with an
    # identical SPDXID. The converter must keep one and warn, so the output
    # graph never contains a colliding @id.
    dup_src = json.loads(json.dumps(source))
    dup_src["packages"].append(json.loads(json.dumps(dup_src["packages"][-1])))
    objset, stats = convert(dup_src)
    text = serialize(objset)
    graph = json.loads(text)["@graph"]
    pkg_ids = [e["spdxId"] for e in graph if e.get("type") == "software_Package"]
    assert stats.warnings.get("duplicate_spdxid") == 1
    assert len(pkg_ids) == len(set(pkg_ids)) == stats.packages
