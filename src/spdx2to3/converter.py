"""Convert an SPDX 2.x JSON SBOM into spec-compliant SPDX 3.0.1 JSON-LD.

The conversion is performed by constructing objects from the official
``spdx-python-model`` (shacl2code-generated) v3_0_1 bindings, so the output is
validated by construction and serialized with the canonical SPDX 3.0.1 context.

Primary entry points:
    * :func:`convert`      -- dict (SPDX 2.x) -> ``SHACLObjectSet`` + stats
    * :func:`convert_file` -- read a 2.x JSON file, write a 3.0.1 JSON-LD file
"""
from __future__ import annotations

import io
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from spdx_python_model import v3_0_1 as m

# ---------------------------------------------------------------------------
# value mappings (SPDX 2.x enumerations -> SPDX 3.0.1 named individuals)
# ---------------------------------------------------------------------------

PURPOSE_MAP = {
    "APPLICATION": m.software_SoftwarePurpose.application,
    "CONTAINER": m.software_SoftwarePurpose.container,
    "LIBRARY": m.software_SoftwarePurpose.library,
    "OPERATING-SYSTEM": m.software_SoftwarePurpose.operatingSystem,
    "OPERATING_SYSTEM": m.software_SoftwarePurpose.operatingSystem,
    "FILE": m.software_SoftwarePurpose.file,
    "SOURCE": m.software_SoftwarePurpose.source,
    "ARCHIVE": m.software_SoftwarePurpose.archive,
    "FRAMEWORK": m.software_SoftwarePurpose.framework,
    "DEVICE": m.software_SoftwarePurpose.device,
    "FIRMWARE": m.software_SoftwarePurpose.firmware,
    "INSTALL": m.software_SoftwarePurpose.install,
    "OTHER": m.software_SoftwarePurpose.other,
}

REL_MAP = {
    "CONTAINS": m.RelationshipType.contains,
    "DESCRIBES": m.RelationshipType.describes,
    "DEPENDS_ON": m.RelationshipType.dependsOn,
    "GENERATES": m.RelationshipType.generates,
    "PREREQUISITE_FOR": m.RelationshipType.hasPrerequisite,
    "OPTIONAL_DEPENDENCY_OF": m.RelationshipType.hasOptionalDependency,
    "BUILD_DEPENDENCY_OF": m.RelationshipType.dependsOn,
    "DEV_DEPENDENCY_OF": m.RelationshipType.dependsOn,
}

# SPDX 2.x SHA/BLAKE checksum algorithm names -> 3.0.1 HashAlgorithm individuals
HASH_MAP = {
    "SHA1": m.HashAlgorithm.sha1,
    "SHA224": m.HashAlgorithm.sha224,
    "SHA256": m.HashAlgorithm.sha256,
    "SHA384": m.HashAlgorithm.sha384,
    "SHA512": m.HashAlgorithm.sha512,
    "SHA3-256": m.HashAlgorithm.sha3_256,
    "SHA3-384": m.HashAlgorithm.sha3_384,
    "SHA3-512": m.HashAlgorithm.sha3_512,
    "MD2": m.HashAlgorithm.md2,
    "MD4": m.HashAlgorithm.md4,
    "MD5": m.HashAlgorithm.md5,
    "MD6": m.HashAlgorithm.md6,
    "BLAKE2b-256": m.HashAlgorithm.blake2b256,
    "BLAKE2b-384": m.HashAlgorithm.blake2b384,
    "BLAKE2b-512": m.HashAlgorithm.blake2b512,
    "BLAKE3": m.HashAlgorithm.blake3,
    "ADLER32": m.HashAlgorithm.adler32,
}

# placeholder values that carry no assertion -> omit the field / relationship
_NULL_VALUES = {None, "", "NONE", "NOASSERTION"}


@dataclass
class ConversionStats:
    """Summary of a conversion, useful for logging and tests."""

    namespace: str = ""
    packages: int = 0
    files: int = 0
    purls: int = 0
    checksums: int = 0
    original_relationships: int = 0
    license_relationships: int = 0
    unique_licenses: int = 0
    creators: int = 0
    root_elements: list[str] = field(default_factory=list)
    warnings: dict[str, int] = field(default_factory=dict)


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9.+_-]+", "-", value).strip("-")


def _parse_created(value: str | None) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def convert(src: dict[str, Any], *, sbom_type: str = "analyzed") -> tuple["m.SHACLObjectSet", ConversionStats]:
    """Convert a parsed SPDX 2.x document into an SPDX 3.0.1 ``SHACLObjectSet``.

    Args:
        src: The SPDX 2.x document, already parsed from JSON.
        sbom_type: The :class:`software_SbomType` individual name for the produced
            SBOM (default ``"analyzed"``, matching after-the-fact image scanning).

    Returns:
        ``(objectset, stats)`` where ``objectset`` can be serialized with
        :func:`serialize` and ``stats`` is a :class:`ConversionStats`.
    """
    ns = src.get("documentNamespace") or "urn:spdx:document"
    warnings: Counter[str] = Counter()
    stats = ConversionStats(namespace=ns)

    def eid(spdx_ref: str) -> str:
        return f"{ns}#{spdx_ref}"

    # -- CreationInfo + creators (agents/tools) -----------------------------
    ci = m.CreationInfo(
        specVersion="3.0.1",
        created=_parse_created(src.get("creationInfo", {}).get("created")),
    )
    created_by: list[Any] = []
    created_using: list[Any] = []
    agents_by_key: dict[tuple[str, str], Any] = {}
    creator_elements: list[Any] = []

    def make_agent(kind: str, name: str):
        key = (kind, name)
        if key in agents_by_key:
            return agents_by_key[key]
        sid = f"{ns}#Agent-{_slug(kind)}-{_slug(name)}"
        if kind == "Person":
            agent = m.Person(spdxId=sid, name=name, creationInfo=ci)
        elif kind == "Tool":
            agent = m.Tool(spdxId=sid, name=name, creationInfo=ci)
        else:
            agent = m.Organization(spdxId=sid, name=name, creationInfo=ci)
        agents_by_key[key] = agent
        creator_elements.append(agent)
        return agent

    for creator in src.get("creationInfo", {}).get("creators", []):
        if ":" not in creator:
            warnings["creator_unparsed"] += 1
            continue
        kind, name = (part.strip() for part in creator.split(":", 1))
        agent = make_agent(kind, name)
        (created_using if kind == "Tool" else created_by).append(agent)
    ci.createdBy = created_by or [make_agent("Organization", "unknown")]
    if created_using:
        ci.createdUsing = created_using

    # -- License expressions (deduplicated) ---------------------------------
    lic_by_expr: dict[str, Any] = {}

    def get_license(expr: str):
        if expr not in lic_by_expr:
            lic_by_expr[expr] = m.simplelicensing_LicenseExpression(
                spdxId=f"{ns}#License-{_slug(expr)}",
                creationInfo=ci,
                simplelicensing_licenseExpression=expr,
            )
        return lic_by_expr[expr]

    # -- Packages -----------------------------------------------------------
    packages: list[Any] = []
    license_rels: list[Any] = []
    container_root = None
    rel_counter = 0
    seen_ids: set[str] = set()  # guard against duplicate SPDXIDs in the source

    def build_hashes(entity: dict[str, Any]) -> list[Any]:
        hashes = []
        for chk in entity.get("checksums", []):
            algo = HASH_MAP.get(chk.get("algorithm"))
            if algo is None:
                warnings[f"hash_unmapped:{chk.get('algorithm')}"] += 1
                continue
            hashes.append(m.Hash(algorithm=algo, hashValue=chk.get("checksumValue")))
        return hashes

    for pkg_src in src.get("packages", []):
        sid = eid(pkg_src["SPDXID"])
        if sid in seen_ids:
            # A duplicate SPDXID would collide into the same JSON-LD @id; keep the
            # first occurrence and drop the rest so the output graph stays valid.
            warnings["duplicate_spdxid"] += 1
            continue
        seen_ids.add(sid)
        purpose = PURPOSE_MAP.get(pkg_src.get("primaryPackagePurpose"))
        if pkg_src.get("primaryPackagePurpose") and purpose is None:
            warnings[f"purpose_unmapped:{pkg_src['primaryPackagePurpose']}"] += 1

        kwargs: dict[str, Any] = dict(spdxId=sid, creationInfo=ci, name=pkg_src.get("name"))
        if pkg_src.get("versionInfo"):
            kwargs["software_packageVersion"] = pkg_src["versionInfo"]
        if purpose is not None:
            kwargs["software_primaryPurpose"] = purpose
        if pkg_src.get("sourceInfo"):
            kwargs["software_sourceInfo"] = pkg_src["sourceInfo"]
        if pkg_src.get("attributionTexts"):
            kwargs["software_attributionText"] = list(pkg_src["attributionTexts"])
        if pkg_src.get("downloadLocation") not in _NULL_VALUES:
            kwargs["software_downloadLocation"] = pkg_src["downloadLocation"]
        if pkg_src.get("homepage") not in _NULL_VALUES:
            kwargs["software_homePage"] = pkg_src["homepage"]
        if pkg_src.get("copyrightText") not in _NULL_VALUES:
            kwargs["software_copyrightText"] = pkg_src["copyrightText"]

        purl = next(
            (e.get("referenceLocator") for e in pkg_src.get("externalRefs", [])
             if e.get("referenceType") == "purl"),
            None,
        )
        if purl:
            kwargs["software_packageUrl"] = purl
            stats.purls += 1

        hashes = build_hashes(pkg_src)
        if hashes:
            kwargs["verifiedUsing"] = hashes
            stats.checksums += len(hashes)

        pkg = m.software_Package(**kwargs)

        supplier = pkg_src.get("supplier")
        if supplier not in _NULL_VALUES and ":" in supplier:
            kind, name = (part.strip() for part in supplier.split(":", 1))
            pkg.suppliedBy = make_agent(kind, name)

        packages.append(pkg)
        if pkg_src.get("primaryPackagePurpose") == "CONTAINER":
            container_root = pkg

        for field_name, rtype in (
            ("licenseDeclared", m.RelationshipType.hasDeclaredLicense),
            ("licenseConcluded", m.RelationshipType.hasConcludedLicense),
        ):
            expr = pkg_src.get(field_name)
            if expr in _NULL_VALUES:
                continue
            license_rels.append(m.Relationship(
                spdxId=f"{ns}#Relationship-lic-{rel_counter}",
                creationInfo=ci, from_=pkg, relationshipType=rtype,
                to=[get_license(expr)],
            ))
            rel_counter += 1

    # -- Files (SPDX 2.x top-level "files"), if present ---------------------
    files: list[Any] = []
    for file_src in src.get("files", []):
        fid = eid(file_src["SPDXID"])
        if fid in seen_ids:
            warnings["duplicate_spdxid"] += 1
            continue
        seen_ids.add(fid)
        fkwargs: dict[str, Any] = dict(
            spdxId=fid, creationInfo=ci, name=file_src.get("fileName"),
        )
        if file_src.get("copyrightText") not in _NULL_VALUES:
            fkwargs["software_copyrightText"] = file_src["copyrightText"]
        hashes = build_hashes(file_src)
        if hashes:
            fkwargs["verifiedUsing"] = hashes
            stats.checksums += len(hashes)
        files.append(m.software_File(**fkwargs))

    # -- Relationships ------------------------------------------------------
    relationships: list[Any] = []
    doc_id = eid("SPDXRef-DOCUMENT")
    root_from_describes: list[str] = []
    for i, rel_src in enumerate(src.get("relationships", [])):
        rtype = REL_MAP.get(rel_src.get("relationshipType"))
        if rtype is None:
            warnings[f"reltype_unmapped:{rel_src.get('relationshipType')}"] += 1
            rtype = m.RelationshipType.other
        frm = rel_src["spdxElementId"]
        to = rel_src["relatedSpdxElement"]
        frm_iri = doc_id if frm == "SPDXRef-DOCUMENT" else eid(frm)
        to_iri = doc_id if to == "SPDXRef-DOCUMENT" else eid(to)
        relationships.append(m.Relationship(
            spdxId=f"{ns}#Relationship-{i}",
            creationInfo=ci, from_=frm_iri, relationshipType=rtype, to=[to_iri],
        ))
        if rel_src.get("relationshipType") == "DESCRIBES" and frm == "SPDXRef-DOCUMENT":
            root_from_describes.append(eid(to))

    # -- SBOM + Document collections ----------------------------------------
    if container_root is None and root_from_describes:
        container_root = root_from_describes[0]
    sbom_root = [container_root] if container_root is not None else (packages[:1] or [])

    licenses = list(lic_by_expr.values())
    sbom_members = packages + files + relationships + license_rels + licenses
    sbom = m.software_Sbom(
        spdxId=f"{ns}#SBOM",
        creationInfo=ci,
        name=src.get("name"),
        software_sbomType=[getattr(m.software_SbomType, sbom_type)],
        rootElement=sbom_root,
        element=sbom_members,
    )

    data_license = src.get("dataLicense") or "CC0-1.0"
    doc = m.SpdxDocument(
        spdxId=doc_id,
        creationInfo=ci,
        name=src.get("name"),
        dataLicense=f"https://spdx.org/licenses/{data_license}",
        profileConformance=[
            m.ProfileIdentifierType.core,
            m.ProfileIdentifierType.software,
            m.ProfileIdentifierType.simpleLicensing,
        ],
        rootElement=[sbom],
        element=[sbom, *sbom_members, *creator_elements],
    )

    objset = m.SHACLObjectSet()
    for obj in [doc, sbom, *packages, *files, *relationships, *license_rels, *licenses, *creator_elements]:
        objset.add(obj)

    stats.packages = len(packages)
    stats.files = len(files)
    stats.original_relationships = len(relationships)
    stats.license_relationships = len(license_rels)
    stats.unique_licenses = len(licenses)
    stats.creators = len(creator_elements)
    stats.root_elements = [getattr(x, "spdxId", x) for x in sbom_root]
    stats.warnings = dict(warnings)
    return objset, stats


def serialize(objset: "m.SHACLObjectSet", *, pretty: bool = True) -> str:
    """Serialize a converted object set to an SPDX 3.0.1 JSON-LD string."""
    buf = io.BytesIO()
    m.JSONLDSerializer().write(objset, buf)
    text = buf.getvalue().decode("utf-8")
    if not pretty:
        return text
    doc = json.loads(text)
    order = {
        "SpdxDocument": 0, "CreationInfo": 1, "software_Sbom": 2,
        "Organization": 3, "Person": 3, "Tool": 4,
        "simplelicensing_LicenseExpression": 5,
        "software_Package": 6, "software_File": 6, "Relationship": 7,
    }
    doc.get("@graph", []).sort(key=lambda e: order.get(e.get("type"), 9))
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def convert_file(inp_path: str, outp_path: str, *, pretty: bool = True,
                 sbom_type: str = "analyzed") -> ConversionStats:
    """Read an SPDX 2.x JSON file and write an SPDX 3.0.1 JSON-LD file."""
    with open(inp_path, encoding="utf-8") as fh:
        src = json.load(fh)
    objset, stats = convert(src, sbom_type=sbom_type)
    with open(outp_path, "w", encoding="utf-8") as fh:
        fh.write(serialize(objset, pretty=pretty))
    return stats
