"""
Machmark - Static binary architecture and format identifier
"Read the machine mark, not the filename"
"""

from machmark.identify import identify, identify_file, format_json, explain_result
from machmark.probe import detect_format, FormatType
from machmark.header import (
    parse_elf,
    parse_pe,
    parse_macho,
    parse_coff_obj,
    ElfInfo,
    PeInfo,
    MachoInfo,
    CoffInfo,
    ISA,
    ABI,
    FileType,
)
from machmark.evidence import (
    collect_evidence,
    compute_confidence,
    Evidence,
    EVIDENCE_WEIGHTS,
)

__version__ = "0.1.0"

__all__ = [
    # Main entry point
    "identify",
    "identify_file",
    # Format detection
    "detect_format",
    "FormatType",
    # Header parsing
    "parse_elf",
    "parse_pe",
    "parse_macho",
    "parse_coff_obj",
    "ElfInfo",
    "PeInfo",
    "MachoInfo",
    "CoffInfo",
    "ISA",
    "ABI",
    "FileType",
    # Evidence collection
    "collect_evidence",
    "compute_confidence",
    "Evidence",
    "EVIDENCE_WEIGHTS",
    # CLI utilities
    "format_json",
    "explain_result",
]
