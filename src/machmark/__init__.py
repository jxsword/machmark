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
    parse_ar,
    ElfInfo,
    PeInfo,
    MachoInfo,
    CoffInfo,
    ArMember,
)
from machmark.evidence import (
    collect_evidence,
    compute_confidence,
    Evidence,
    EVIDENCE_WEIGHTS,
)
from machmark.corpus import load_corpus, load_ground_truth, match_samples_to_ground_truth, CorpusSample, GroundTruth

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
    "parse_ar",
    "ElfInfo",
    "PeInfo",
    "MachoInfo",
    "CoffInfo",
    "ArMember",
    # Evidence collection
    "collect_evidence",
    "compute_confidence",
    "Evidence",
    "EVIDENCE_WEIGHTS",
    # Corpus handling
    "load_corpus",
    "load_ground_truth",
    "match_samples_to_ground_truth",
    "CorpusSample",
    "GroundTruth",
    # CLI utilities
    "format_json",
    "explain_result",
]