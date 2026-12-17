"""
Unified entry point for Machmark binary identification.
Connects the four-layer pipeline: probe -> header -> evidence -> confidence.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union
from pathlib import Path

from machmark.probe import probe, ProbeResult, FormatType
from machmark.header import (
    parse_header, ElfInfo, PeInfo, MachoInfo, CoffInfo,
    ISA, ABI, FileType, Endian,
)
from machmark.evidence import (
    collect_evidence, compute_confidence, aggregate_result,
    EvidenceCollection, EvidenceType,
)


@dataclass
class IdentifyOptions:
    """Options for identification process."""
    max_depth: int = 10
    include_raw_fields: bool = True
    include_evidence: bool = True
    minimal_binary_heuristic: bool = True
    packed_penalty: bool = True


def identify(data: bytes, options: Optional[IdentifyOptions] = None) -> Dict[str, Any]:
    """
    Main identification entry point.

    Args:
        data: Binary data to analyze
        options: Optional identification options

    Returns:
        Dictionary with identification results (format, ISA, bits, ABI, confidence, etc.)
    """
    if options is None:
        options = IdentifyOptions()

    # Layer 1: Probe - Magic number detection and format dispatch
    probe_result = probe(data, max_depth=options.max_depth)

    # Layer 2: Header - Format-specific parsing
    header_info = parse_header(data, probe_result)

    # Layer 3 & 4: Evidence collection and confidence voting
    return _process_result(data, probe_result, header_info, options)


def identify_file(path: Union[str, Path], options: Optional[IdentifyOptions] = None) -> Dict[str, Any]:
    """
    Identify a binary file from disk.

    Args:
        path: Path to binary file
        options: Optional identification options

    Returns:
        Dictionary with identification results
    """
    with open(path, 'rb') as f:
        data = f.read()
    return identify(data, options)


def _process_result(data: bytes, probe_result: ProbeResult, header_info: Any,
                    options: IdentifyOptions) -> Dict[str, Any]:
    """Process probe and header results into final identification."""

    # Handle multi-arch formats (Fat Binary, ar archive)
    if probe_result.format in (FormatType.MACHO_FAT, FormatType.AR):
        return _process_multi_arch(data, probe_result, header_info, options)

    # Single architecture processing
    return _process_single_arch(data, probe_result, header_info, options)


def _process_single_arch(data: bytes, probe_result: ProbeResult, header_info: Any,
                         options: IdentifyOptions) -> Dict[str, Any]:
    """Process single-architecture binary."""

    # Determine if minimal binary
    is_minimal = False
    if options.minimal_binary_heuristic:
        is_minimal = _is_minimal_binary(probe_result.format, header_info)

    # Collect evidence
    evidence_collection = collect_evidence(
        data, probe_result, header_info, is_minimal=is_minimal
    )

    # Compute confidence
    confidence = compute_confidence(evidence_collection)

    # Apply packed penalty if detected
    is_packed = any(
        ev.details.get('packed_suspected') or ev.details.get('packer')
        for ev in evidence_collection.heuristic
    )
    if options.packed_penalty and is_packed:
        confidence *= 0.5

    # Aggregate final result
    result = aggregate_result(probe_result, header_info, evidence_collection, confidence)

    # Optionally strip raw_fields and evidence
    if not options.include_raw_fields:
        result.pop('raw_fields', None)
    if not options.include_evidence:
        result.pop('evidence', None)

    return result


def _process_multi_arch(data: bytes, probe_result: ProbeResult, header_info: Any,
                        options: IdentifyOptions) -> Dict[str, Any]:
    """Process multi-architecture binary (Fat/ar)."""

    fmt_str = 'MACHO_FAT' if probe_result.format == FormatType.MACHO_FAT else 'AR'

    architectures = []
    header_idx = 0
    for arch_probe in probe_result.architectures:
        if arch_probe.format == FormatType.UNKNOWN:
            continue
        if header_idx >= len(header_info):
            # No more parsed headers available
            break

        arch_header = header_info[header_idx]
        header_idx += 1

        if arch_header is None:
            # Parse this architecture's slice
            arch_data = data[arch_probe.offset:arch_probe.offset + arch_probe.size]
            if arch_data:
                arch_probe_result = probe(arch_data)
                arch_header = parse_header(arch_data, arch_probe_result)

        if arch_header:
            arch_result = _process_single_arch(data, arch_probe, arch_header, options)
            architectures.append({
                'offset': arch_probe.offset,
                'size': arch_probe.size,
                'result': arch_result,
            })

    result = {
        'format': fmt_str,
        'architectures': architectures,
        'warnings': probe_result.warnings,
    }

    if options.include_raw_fields:
        result['raw_fields'] = getattr(header_info, 'raw_fields', {}) if not isinstance(header_info, list) else {}

    return result


def _is_minimal_binary(fmt: FormatType, header_info: Any) -> bool:
    """Heuristic to detect minimal/stripped binaries."""
    if fmt == FormatType.ELF and isinstance(header_info, ElfInfo):
        has_interp = header_info.interp is not None
        has_dynsym = any(s.get('name') == '.dynsym' for s in header_info.sections)
        has_symtab = any(s.get('name') == '.symtab' for s in header_info.sections)
        has_dynamic = any(s.get('name') == '.dynamic' for s in header_info.sections)
        return not (has_interp or has_dynsym or has_symtab or has_dynamic)

    elif fmt == FormatType.PE and isinstance(header_info, PeInfo):
        # PE minimal: no imports, no exports, few sections
        return len(header_info.imports) == 0 and len(header_info.exports) == 0 and len(header_info.sections) <= 3

    elif fmt == FormatType.MACHO and isinstance(header_info, MachoInfo):
        # Mach-O minimal: no dylibs, no symbols
        return len(header_info.dylibs) == 0 and header_info.raw_fields.get('symtab') is None

    return False


def explain_result(result: Dict[str, Any]) -> str:
    """
    Generate human-readable explanation of identification result.

    Args:
        result: Result dictionary from identify()

    Returns:
        Formatted explanation string
    """
    lines = []

    if 'architectures' in result:
        # Multi-arch
        lines.append(f"Format: {result['format']} (multi-architecture)")
        lines.append(f"Architectures found: {len(result['architectures'])}")
        for i, arch in enumerate(result['architectures']):
            r = arch['result']
            lines.append(f"  [{i}] Offset: 0x{arch['offset']:x}, Size: {arch['size']}")
            lines.append(f"      Format: {r.get('format', '?')}, ISA: {r.get('isa', '?')}, "
                         f"Bits: {r.get('bits', '?')}, ABI: {r.get('abi', '?')}")
            lines.append(f"      Confidence: {r.get('confidence', 0):.2%} ({get_confidence_level(r.get('confidence', 0))})")
            if r.get('warnings'):
                lines.append(f"      Warnings: {', '.join(r['warnings'])}")
    else:
        # Single arch
        lines.append(f"Format: {result.get('format', '?')}")
        lines.append(f"ISA: {result.get('isa', '?')}")
        lines.append(f"Bits: {result.get('bits', '?')}")
        lines.append(f"Endian: {result.get('endian', '?')}")
        lines.append(f"ABI: {result.get('abi', '?')}")
        lines.append(f"File Type: {result.get('filetype', '?')}")
        conf = result.get('confidence', 0)
        lines.append(f"Confidence: {conf:.2%} ({get_confidence_level(conf)})")

        if result.get('warnings'):
            lines.append(f"Warnings: {', '.join(result['warnings'])}")

        if result.get('evidence'):
            lines.append("\nEvidence:")
            by_type: Dict[str, List[Dict]] = {}
            for ev in result['evidence']:
                t = ev['type']
                if t not in by_type:
                    by_type[t] = []
                by_type[t].append(ev)

            for etype, evidences in by_type.items():
                lines.append(f"  {etype}:")
                for ev in evidences:
                    lines.append(f"    - {ev['field']}: {ev['value']} (weight: {ev['weight']:.2f})")

    return '\n'.join(lines)


def get_confidence_level(confidence: float) -> str:
    """Get confidence level string."""
    if confidence >= 0.85:
        return "high"
    elif confidence >= 0.60:
        return "medium"
    else:
        return "low"


def format_json(result: Dict[str, Any], indent: int = 2) -> str:
    """Format result as JSON string."""
    import json
    return json.dumps(result, indent=indent, ensure_ascii=False)


# Convenience functions for specific formats
def identify_elf(data: bytes) -> Dict[str, Any]:
    """Identify ELF binary specifically."""
    from machmark.probe import probe, FormatType
    from machmark.header import parse_elf

    probe_result = probe(data)
    if probe_result.format != FormatType.ELF:
        return {'format': 'UNKNOWN', 'error': 'Not an ELF file'}

    header_info = parse_elf(data)
    return _process_single_arch(data, probe_result, header_info, IdentifyOptions())


def identify_pe(data: bytes) -> Dict[str, Any]:
    """Identify PE/COFF binary specifically."""
    from machmark.probe import probe, FormatType
    from machmark.header import parse_pe

    probe_result = probe(data)
    if probe_result.format not in (FormatType.PE, FormatType.COFF_OBJ):
        return {'format': 'UNKNOWN', 'error': 'Not a PE/COFF file'}

    header_info = parse_pe(data)
    return _process_single_arch(data, probe_result, header_info, IdentifyOptions())


def identify_macho(data: bytes) -> Dict[str, Any]:
    """Identify Mach-O binary specifically."""
    from machmark.probe import probe, FormatType
    from machmark.header import parse_macho

    probe_result = probe(data)
    if probe_result.format not in (FormatType.MACHO, FormatType.MACHO_FAT):
        return {'format': 'UNKNOWN', 'error': 'Not a Mach-O file'}

    header_info = parse_macho(data)
    return _process_single_arch(data, probe_result, header_info, IdentifyOptions())


def identify_ar(data: bytes) -> Dict[str, Any]:
    """Identify ar archive specifically."""
    from machmark.probe import probe, FormatType
    from machmark.header import parse_ar

    probe_result = probe(data)
    if probe_result.format != FormatType.AR:
        return {'format': 'UNKNOWN', 'error': 'Not an ar archive'}

    header_info = parse_ar(data)
    return _process_multi_arch(data, probe_result, header_info, IdentifyOptions())


# Batch identification
def identify_batch(paths: List[Union[str, Path]],
                   options: Optional[IdentifyOptions] = None) -> List[Dict[str, Any]]:
    """
    Identify multiple files.

    Args:
        paths: List of file paths
        options: Optional identification options

    Returns:
        List of result dictionaries
    """
    results = []
    for path in paths:
        try:
            result = identify_file(path, options)
            result['_path'] = str(path)
            results.append(result)
        except Exception as e:
            results.append({
                '_path': str(path),
                'format': 'ERROR',
                'error': str(e),
            })
    return results