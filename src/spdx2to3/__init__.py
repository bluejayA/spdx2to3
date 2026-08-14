"""spdx2to3 -- convert SPDX 2.x JSON SBOMs into spec-compliant SPDX 3.0.1 JSON-LD."""
from .converter import (
    ConversionStats,
    convert,
    convert_file,
    serialize,
)

__all__ = ["convert", "convert_file", "serialize", "ConversionStats", "__version__"]
__version__ = "0.1.0"
