"""Command-line interface for spdx2to3."""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .converter import convert_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="spdx2to3",
        description="Convert an SPDX 2.x JSON SBOM into SPDX 3.0.1 JSON-LD.",
    )
    parser.add_argument("input", help="Path to the SPDX 2.x JSON input file")
    parser.add_argument("output", help="Path to write the SPDX 3.0.1 JSON-LD output")
    parser.add_argument(
        "--sbom-type", default="analyzed",
        choices=["analyzed", "build", "deployed", "design", "runtime", "source"],
        help="software_SbomType for the produced SBOM (default: analyzed)",
    )
    parser.add_argument(
        "--compact", action="store_true",
        help="Emit compact single-line JSON instead of pretty-printed output",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress the summary report")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    stats = convert_file(
        args.input, args.output, pretty=not args.compact, sbom_type=args.sbom_type,
    )
    if not args.quiet:
        print(f"[spdx2to3] wrote {args.output}", file=sys.stderr)
        print(f"[spdx2to3]   packages            : {stats.packages}", file=sys.stderr)
        print(f"[spdx2to3]   files               : {stats.files}", file=sys.stderr)
        print(f"[spdx2to3]   PURLs preserved     : {stats.purls}", file=sys.stderr)
        print(f"[spdx2to3]   checksums preserved : {stats.checksums}", file=sys.stderr)
        print(f"[spdx2to3]   relationships       : {stats.original_relationships} "
              f"(+{stats.license_relationships} license)", file=sys.stderr)
        print(f"[spdx2to3]   creators            : {stats.creators}", file=sys.stderr)
        if stats.warnings:
            print(f"[spdx2to3]   WARNINGS            : {stats.warnings}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
