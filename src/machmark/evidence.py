"""
Evidence collection and weighted confidence voting for binary identification.
"""

from __future__ import annotations
import math
import struct
from enum import Enum
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, Tuple, Set
from collections import defaultdict

from machmark.probe import FormatType, ProbeResult
from machmark.header import (
    ElfInfo, PeInfo, MachoInfo, CoffInfo,
    ISA, ABI, FileType, Endian,
    ELF_MACHINE_MAP, ELF_OSABI_MAP, ELF_TYPE_MAP,
    PE_MACHINE_MAP, PE_SUBSYSTEM_MAP,
    MACHO_CPUTYPE_MAP, MACHO_FILETYPE_MAP,
)


# ============================================================================
# Evidence Types and Weights
# ============================================================================

class EvidenceType(str, Enum):
    """Types of evidence for identification."""
    HEADER_FIELD = "header_field"
    SECTION_PATTERN = "section_pattern"
    INSTRUCTION_PATTERN = "instruction_pattern"
    RELOCATION_TYPE = "relocation_type"
    DYNAMIC_LINK = "dynamic_link"
    HEURISTIC = "heuristic"


# Default evidence weights (must sum to 1.0 for normalization)
EVIDENCE_WEIGHTS: Dict[EvidenceType, float] = {
    EvidenceType.HEADER_FIELD: 0.55,
    EvidenceType.SECTION_PATTERN: 0.15,
    EvidenceType.INSTRUCTION_PATTERN: 0.15,
    EvidenceType.RELOCATION_TYPE: 0.05,
    EvidenceType.DYNAMIC_LINK: 0.05,
    EvidenceType.HEURISTIC: 0.05,
}

# Minimal binary: boost header field weight
MINIMAL_EVIDENCE_WEIGHTS: Dict[EvidenceType, float] = {
    EvidenceType.HEADER_FIELD: 0.70,
    EvidenceType.SECTION_PATTERN: 0.10,
    EvidenceType.INSTRUCTION_PATTERN: 0.10,
    EvidenceType.RELOCATION_TYPE: 0.05,
    EvidenceType.DYNAMIC_LINK: 0.03,
    EvidenceType.HEURISTIC: 0.02,
}


@dataclass
class Evidence:
    """Single piece of evidence."""
    type: EvidenceType
    field: str
    value: str
    weight: float  # 0.0 to 1.0 confidence in this specific evidence
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EvidenceCollection:
    """Collection of all evidence for a binary."""
    header_field: List[Evidence] = field(default_factory=list)
    section_pattern: List[Evidence] = field(default_factory=list)
    instruction_pattern: List[Evidence] = field(default_factory=list)
    relocation_type: List[Evidence] = field(default_factory=list)
    dynamic_link: List[Evidence] = field(default_factory=list)
    heuristic: List[Evidence] = field(default_factory=list)

    def all_evidence(self) -> List[Evidence]:
        """Get all evidence as flat list."""
        return (
            self.header_field + self.section_pattern + self.instruction_pattern +
            self.relocation_type + self.dynamic_link + self.heuristic
        )

    def by_type(self, etype: EvidenceType) -> List[Evidence]:
        """Get evidence of specific type."""
        return getattr(self, etype.value)


# ============================================================================
# Instruction Pattern Matching (using Capstone)
# ============================================================================

# Architecture-specific instruction patterns for identification
INSTRUCTION_PATTERNS: Dict[ISA, List[Dict[str, Any]]] = {
    ISA.X86: [
        {'mnemonic': 'push', 'op_str_contains': 'ebp', 'feature': 'x86_prologue'},
        {'mnemonic': 'mov', 'op_str_contains': 'ebp, esp', 'feature': 'x86_prologue'},
        {'mnemonic': 'call', 'feature': 'x86_call'},
    ],
    ISA.X86_64: [
        {'mnemonic': 'push', 'op_str_contains': 'rbp', 'feature': 'x86_64_prologue'},
        {'mnemonic': 'mov', 'op_str_contains': 'rbp, rsp', 'feature': 'x86_64_prologue'},
        {'mnemonic': 'sub', 'op_str_contains': 'rsp', 'feature': 'x86_64_stack_alloc'},
        {'mnemonic': 'call', 'feature': 'x86_64_call'},
        {'mnemonic': 'lea', 'op_str_contains': 'rip', 'feature': 'x86_64_rip_relative'},
    ],
    ISA.ARM32: [
        {'mnemonic': 'push', 'op_str_contains': 'lr', 'feature': 'arm32_prologue'},
        {'mnemonic': 'stmfd', 'op_str_contains': 'lr', 'feature': 'arm32_prologue'},
        {'mnemonic': 'bl', 'feature': 'arm32_call'},
        {'mnemonic': 'bx', 'op_str_contains': 'lr', 'feature': 'arm32_return'},
    ],
    ISA.AARCH64: [
        {'mnemonic': 'stp', 'op_str_contains': 'sp', 'feature': 'aarch64_prologue'},
        {'mnemonic': 'sub', 'op_str_contains': 'sp, sp', 'feature': 'aarch64_stack_alloc'},
        {'mnemonic': 'bl', 'feature': 'aarch64_call'},
        {'mnemonic': 'adrp', 'feature': 'aarch64_adrp'},
        {'mnemonic': 'ldr', 'op_str_contains': '[sp', 'feature': 'aarch64_stack_access'},
    ],
    ISA.RISCV32: [
        {'mnemonic': 'addi', 'op_str_contains': 'sp, sp', 'feature': 'riscv32_stack_alloc'},
        {'mnemonic': 'sd', 'op_str_contains': 'sp', 'feature': 'riscv32_stack_store'},
        {'mnemonic': 'jal', 'feature': 'riscv32_call'},
        {'mnemonic': 'auipc', 'feature': 'riscv32_auipc'},
    ],
    ISA.RISCV64: [
        {'mnemonic': 'addi', 'op_str_contains': 'sp, sp', 'feature': 'riscv64_stack_alloc'},
        {'mnemonic': 'sd', 'op_str_contains': 'sp', 'feature': 'riscv64_stack_store'},
        {'mnemonic': 'jal', 'feature': 'riscv64_call'},
        {'mnemonic': 'auipc', 'feature': 'riscv64_auipc'},
    ],
    ISA.MIPS32: [
        {'mnemonic': 'addiu', 'op_str_contains': 'sp, sp', 'feature': 'mips32_stack_alloc'},
        {'mnemonic': 'sw', 'op_str_contains': 'sp', 'feature': 'mips32_stack_store'},
        {'mnemonic': 'jal', 'feature': 'mips32_call'},
        {'mnemonic': 'lui', 'feature': 'mips32_lui'},
    ],
    ISA.MIPS64: [
        {'mnemonic': 'daddiu', 'op_str_contains': 'sp, sp', 'feature': 'mips64_stack_alloc'},
        {'mnemonic': 'sd', 'op_str_contains': 'sp', 'feature': 'mips64_stack_store'},
        {'mnemonic': 'jal', 'feature': 'mips64_call'},
        {'mnemonic': 'lui', 'feature': 'mips64_lui'},
    ],
}


def get_capstone_arch(isa: ISA, bits: Optional[int], endian: Endian) -> Tuple[Optional[int], Optional[int]]:
    """Map ISA to Capstone architecture and mode constants."""
    try:
        from capstone import (
            CS_ARCH_X86, CS_ARCH_ARM, CS_ARCH_ARM64, CS_ARCH_RISCV,
            CS_ARCH_MIPS, CS_MODE_16, CS_MODE_32, CS_MODE_64,
            CS_MODE_LITTLE_ENDIAN, CS_MODE_BIG_ENDIAN,
        )
    except ImportError:
        return None, None

    mode = 0
    if endian == Endian.LITTLE:
        mode |= CS_MODE_LITTLE_ENDIAN
    else:
        mode |= CS_MODE_BIG_ENDIAN

    if isa in (ISA.X86, ISA.X86_64):
        arch = CS_ARCH_X86
        if bits == 64 or isa == ISA.X86_64:
            mode |= CS_MODE_64
        elif bits == 32 or isa == ISA.X86:
            mode |= CS_MODE_32
        else:
            mode |= CS_MODE_32
    elif isa == ISA.ARM32:
        arch = CS_ARCH_ARM
        mode |= CS_MODE_32
    elif isa == ISA.AARCH64:
        arch = CS_ARCH_ARM64
    elif isa in (ISA.RISCV32, ISA.RISCV64):
        arch = CS_ARCH_RISCV
        if bits == 64 or isa == ISA.RISCV64:
            mode |= CS_MODE_64
        else:
            mode |= CS_MODE_32
    elif isa in (ISA.MIPS32, ISA.MIPS64):
        arch = CS_ARCH_MIPS
        if bits == 64 or isa == ISA.MIPS64:
            mode |= CS_MODE_64
        else:
            mode |= CS_MODE_32
    else:
        return None, None

    return arch, mode


def sample_instructions(data: bytes, offset: int, max_bytes: int = 64,
                        isa: ISA = ISA.UNKNOWN, bits: Optional[int] = None,
                        endian: Endian = Endian.LITTLE) -> List[Evidence]:
    """
    Sample instructions at given offset and match against known patterns.

    Returns list of instruction pattern evidence.
    """
    evidence = []

    if isa == ISA.UNKNOWN or bits is None:
        return evidence

    # Try to use Capstone
    arch, mode = get_capstone_arch(isa, bits, endian)
    if arch is None:
        return evidence

    try:
        from capstone import Cs, CsError
        md = Cs(arch, mode)
        md.detail = True
        md.skipdata = True

        code = data[offset:offset + max_bytes]
        if len(code) < 4:
            return evidence

        matched_features = set()
        for insn in md.disasm(code, offset):
            # Match against patterns
            patterns = INSTRUCTION_PATTERNS.get(isa, [])
            for pattern in patterns:
                mnemonic_match = pattern.get('mnemonic') == insn.mnemonic
                op_str_match = True
                if 'op_str_contains' in pattern:
                    op_str_match = pattern['op_str_contains'] in insn.op_str

                if mnemonic_match and op_str_match:
                    feature = pattern['feature']
                    if feature not in matched_features:
                        matched_features.add(feature)
                        evidence.append(Evidence(
                            type=EvidenceType.INSTRUCTION_PATTERN,
                            field='entry_insns',
                            value=feature,
                            weight=0.8,
                            details={'mnemonic': insn.mnemonic, 'op_str': insn.op_str, 'address': insn.address}
                        ))

    except Exception:
        # Capstone not available or decoding failed
        pass

    return evidence


# ============================================================================
# Section Pattern Matching
# ============================================================================

# Known section name patterns per format/ISA
ELF_SECTION_PATTERNS: Dict[str, Dict[str, float]] = {
    '.text': {'weight': 0.9, 'feature': 'code_section'},
    '.data': {'weight': 0.7, 'feature': 'data_section'},
    '.bss': {'weight': 0.7, 'feature': 'bss_section'},
    '.rodata': {'weight': 0.6, 'feature': 'rodata_section'},
    '.interp': {'weight': 0.95, 'feature': 'interpreter'},
    '.dynamic': {'weight': 0.9, 'feature': 'dynamic_section'},
    '.dynsym': {'weight': 0.8, 'feature': 'dynsym_section'},
    '.dynstr': {'weight': 0.8, 'feature': 'dynstr_section'},
    '.got': {'weight': 0.7, 'feature': 'got_section'},
    '.plt': {'weight': 0.8, 'feature': 'plt_section'},
    '.rel.': {'weight': 0.7, 'feature': 'rel_section', 'prefix': True},
    '.rela.': {'weight': 0.7, 'feature': 'rela_section', 'prefix': True},
    '.init': {'weight': 0.6, 'feature': 'init_section'},
    '.fini': {'weight': 0.6, 'feature': 'fini_section'},
    '.note.': {'weight': 0.7, 'feature': 'note_section', 'prefix': True},
    '.gnu.hash': {'weight': 0.7, 'feature': 'gnu_hash'},
    '.eh_frame': {'weight': 0.7, 'feature': 'eh_frame'},
    '.eh_frame_hdr': {'weight': 0.6, 'feature': 'eh_frame_hdr'},
}

PE_SECTION_PATTERNS: Dict[str, Dict[str, float]] = {
    '.text': {'weight': 0.9, 'feature': 'code_section'},
    '.data': {'weight': 0.7, 'feature': 'data_section'},
    '.bss': {'weight': 0.7, 'feature': 'bss_section'},
    '.rdata': {'weight': 0.7, 'feature': 'rdata_section'},
    '.idata': {'weight': 0.8, 'feature': 'import_section'},
    '.edata': {'weight': 0.8, 'feature': 'export_section'},
    '.pdata': {'weight': 0.7, 'feature': 'pdata_section'},
    '.xdata': {'weight': 0.7, 'feature': 'xdata_section'},
    '.reloc': {'weight': 0.7, 'feature': 'reloc_section'},
    '.rsrc': {'weight': 0.7, 'feature': 'resource_section'},
    '.tls': {'weight': 0.6, 'feature': 'tls_section'},
}

MACHO_SECTION_PATTERNS: Dict[str, Dict[str, float]] = {
    '__text': {'weight': 0.9, 'feature': 'code_section'},
    '__data': {'weight': 0.7, 'feature': 'data_section'},
    '__bss': {'weight': 0.7, 'feature': 'bss_section'},
    '__const': {'weight': 0.6, 'feature': 'const_section'},
    '__objc_': {'weight': 0.8, 'feature': 'objc_section', 'prefix': True},
    '__stubs': {'weight': 0.7, 'feature': 'stubs_section'},
    '__stub_helper': {'weight': 0.6, 'feature': 'stub_helper'},
    '__cstring': {'weight': 0.6, 'feature': 'cstring_section'},
    '__unwind_info': {'weight': 0.7, 'feature': 'unwind_info'},
    '__eh_frame': {'weight': 0.7, 'feature': 'eh_frame'},
    '__linkedit': {'weight': 0.8, 'feature': 'linkedit_section'},
}


def collect_section_evidence(format_type: FormatType, sections: List[Dict[str, Any]]) -> List[Evidence]:
    """Collect evidence from section names and patterns."""
    evidence = []

    if format_type == FormatType.ELF:
        patterns = ELF_SECTION_PATTERNS
    elif format_type == FormatType.PE:
        patterns = PE_SECTION_PATTERNS
    elif format_type == FormatType.MACHO:
        patterns = MACHO_SECTION_PATTERNS
    else:
        return evidence

    found_features = set()
    for sec in sections:
        name = sec.get('name', '') or sec.get('sectname', '')
        for pattern_name, pattern_info in patterns.items():
            is_prefix = pattern_info.get('prefix', False)
            match = name.startswith(pattern_name) if is_prefix else name == pattern_name
            if match:
                feature = pattern_info['feature']
                if feature not in found_features:
                    found_features.add(feature)
                    evidence.append(Evidence(
                        type=EvidenceType.SECTION_PATTERN,
                        field='section_names',
                        value=feature,
                        weight=pattern_info['weight'],
                        details={'section': name}
                    ))

    return evidence


# ============================================================================
# Relocation Type Consistency
# ============================================================================

# Expected relocation types per ISA (subset)
RELOC_TYPE_MAP: Dict[ISA, Set[int]] = {
    ISA.X86: {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20},  # R_386_*
    ISA.X86_64: {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42},  # R_X86_64_*
    ISA.ARM32: {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40},  # R_ARM_*
    ISA.AARCH64: set(range(256, 512)),  # R_AARCH64_*
    ISA.RISCV32: set(range(512, 768)),  # R_RISCV_*
    ISA.RISCV64: set(range(512, 768)),  # R_RISCV_*
    ISA.MIPS32: set(range(768, 1024)),  # R_MIPS_*
    ISA.MIPS64: set(range(768, 1024)),
}


def collect_relocation_evidence(format_type: FormatType, relocations: List[Dict[str, Any]],
                                 isa: ISA) -> List[Evidence]:
    """Collect evidence from relocation types."""
    evidence = []

    if not relocations or isa == ISA.UNKNOWN:
        return evidence

    expected_types = RELOC_TYPE_MAP.get(isa, set())
    if not expected_types:
        return evidence

    match_count = 0
    total = len(relocations)
    matched_types = set()

    for reloc in relocations:
        r_type = reloc.get('type', 0)
        if r_type in expected_types:
            match_count += 1
            matched_types.add(r_type)

    if total > 0:
        weight = match_count / total
        evidence.append(Evidence(
            type=EvidenceType.RELOCATION_TYPE,
            field='reloc_types',
            value=f'{match_count}/{total} match ISA={isa.value}',
            weight=weight,
            details={'matched_types': list(matched_types), 'total': total}
        ))

    return evidence


# ============================================================================
# Dynamic Link Evidence
# ============================================================================

def collect_dynamic_link_evidence(format_type: FormatType, info: Any) -> List[Evidence]:
    """Collect evidence from dynamic linking information."""
    evidence = []

    if format_type == FormatType.ELF and isinstance(info, ElfInfo):
        # Check interpreter path
        if info.interp:
            evidence.append(Evidence(
                type=EvidenceType.DYNAMIC_LINK,
                field='interp_path',
                value=info.interp,
                weight=0.9,
                details={'path': info.interp}
            ))

            # Linux vs BSD vs Android from interpreter path
            if 'ld-linux' in info.interp:
                evidence.append(Evidence(
                    type=EvidenceType.DYNAMIC_LINK,
                    field='abi_hint',
                    value='linux',
                    weight=0.8,
                ))
            elif 'ld.so' in info.interp and 'freebsd' in info.interp.lower():
                evidence.append(Evidence(
                    type=EvidenceType.DYNAMIC_LINK,
                    field='abi_hint',
                    value='freebsd',
                    weight=0.8,
                ))
            elif '/system/bin/linker' in info.interp:
                evidence.append(Evidence(
                    type=EvidenceType.DYNAMIC_LINK,
                    field='abi_hint',
                    value='android',
                    weight=0.9,
                ))

        # Check DT_NEEDED libraries
        for lib in info.dynlibs:
            if 'libc.so' in lib or 'libdl.so' in lib or 'libpthread.so' in lib:
                evidence.append(Evidence(
                    type=EvidenceType.DYNAMIC_LINK,
                    field='dynlib',
                    value=lib,
                    weight=0.6,
                ))

    elif format_type == FormatType.PE and isinstance(info, PeInfo):
        # Check imported DLLs
        for imp in info.imports:
            dll = imp.get('dll', '').lower()
            if dll in ('kernel32.dll', 'ntdll.dll', 'user32.dll', 'msvcrt.dll', 'advapi32.dll'):
                evidence.append(Evidence(
                    type=EvidenceType.DYNAMIC_LINK,
                    field='import_dll',
                    value=dll,
                    weight=0.8,
                    details={'dll': dll}
                ))

    elif format_type == FormatType.MACHO and isinstance(info, MachoInfo):
        # Check dylibs
        for dylib in info.dylibs:
            if 'libSystem' in dylib or 'libc++' in dylib or 'libobjc' in dylib:
                evidence.append(Evidence(
                    type=EvidenceType.DYNAMIC_LINK,
                    field='dylib',
                    value=dylib,
                    weight=0.8,
                ))

            # Platform detection from dylib paths
            if '/System/Library/' in dylib or '/usr/lib/libSystem' in dylib:
                evidence.append(Evidence(
                    type=EvidenceType.DYNAMIC_LINK,
                    field='abi_hint',
                    value='macos',
                    weight=0.9,
                ))

    return evidence


# ============================================================================
# Heuristic Evidence (entropy, strings, file size, etc.)
# ============================================================================

def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of byte data."""
    if not data:
        return 0.0

    freq = [0] * 256
    for b in data:
        freq[b] += 1

    entropy = 0.0
    length = len(data)
    for count in freq:
        if count > 0:
            p = count / length
            entropy -= p * math.log2(p)

    return entropy


def collect_heuristic_evidence(data: bytes, format_type: FormatType,
                                info: Any, probe_result: ProbeResult) -> List[Evidence]:
    """Collect heuristic evidence (entropy, packed detection, etc.)."""
    evidence = []

    # Entropy check for packed detection
    # Sample multiple regions
    sample_size = min(4096, len(data))
    if sample_size > 0:
        entropy = calculate_entropy(data[:sample_size])
        if entropy > 7.5:
            evidence.append(Evidence(
                type=EvidenceType.HEURISTIC,
                field='entropy',
                value=f'{entropy:.2f}',
                weight=0.7,
                details={'entropy': entropy, 'packed_suspected': True}
            ))
        elif entropy < 1.0:
            evidence.append(Evidence(
                type=EvidenceType.HEURISTIC,
                field='entropy',
                value=f'{entropy:.2f}',
                weight=0.3,
                details={'entropy': entropy, 'low_entropy': True}
            ))

    # Check for UPX section names
    if format_type in (FormatType.ELF, FormatType.PE):
        sections = getattr(info, 'sections', [])
        for sec in sections:
            name = sec.get('name', '') or sec.get('sectname', '')
            if name.upper().startswith('UPX') or name.upper().startswith('ASPack'):
                evidence.append(Evidence(
                    type=EvidenceType.HEURISTIC,
                    field='section_name',
                    value=name,
                    weight=0.9,
                    details={'packer': 'UPX' if 'UPX' in name.upper() else 'ASPack'}
                ))

    # Check for import library patterns
    if format_type == FormatType.PE and isinstance(info, PeInfo):
        if info.characteristics & 0x2000:  # DLL characteristic
            # But check if it's actually an import library (no code sections)
            has_code = False
            for sec in info.sections:
                chars = sec.get('characteristics', 0)
                if chars & 0x20:  # IMAGE_SCN_CNT_CODE
                    has_code = True
                    break
            if not has_code and info.imports:
                evidence.append(Evidence(
                    type=EvidenceType.HEURISTIC,
                    field='import_library',
                    value='suspected_import_library',
                    weight=0.8,
                    details={'has_code_section': False, 'has_imports': True}
                ))

    # Minimal binary detection
    if format_type == FormatType.ELF and isinstance(info, ElfInfo):
        has_interp = info.interp is not None
        has_dynsym = any(s.get('name') == '.dynsym' for s in info.sections)
        has_symtab = any(s.get('name') == '.symtab' for s in info.sections)
        if not has_interp and not has_dynsym and not has_symtab:
            evidence.append(Evidence(
                type=EvidenceType.HEURISTIC,
                field='minimal_binary',
                value='stripped_no_dynamic',
                weight=0.6,
                details={'has_interp': has_interp, 'has_dynsym': has_dynsym, 'has_symtab': has_symtab}
            ))

    # Cross-compiled detection (simplified)
    if format_type == FormatType.ELF and isinstance(info, ElfInfo):
        if info.ei_osabi == 0 and info.abi == ABI.LINUX:
            # SysV ABI on Linux - could be cross-compiled
            pass  # Not definitive enough

    # Truncation detection
    if probe_result.warnings:
        for w in probe_result.warnings:
            if 'truncat' in w.lower():
                evidence.append(Evidence(
                    type=EvidenceType.HEURISTIC,
                    field='truncated',
                    value=w,
                    weight=0.5,
                    details={'warning': w}
                ))

    return evidence


# ============================================================================
# Header Field Evidence
# ============================================================================

def collect_header_evidence(format_type: FormatType, info: Any) -> List[Evidence]:
    """Collect evidence from header fields."""
    evidence = []

    if format_type == FormatType.ELF and isinstance(info, ElfInfo):
        # e_machine
        if info.e_machine in ELF_MACHINE_MAP:
            isa = ELF_MACHINE_MAP[info.e_machine]
            evidence.append(Evidence(
                type=EvidenceType.HEADER_FIELD,
                field='e_machine',
                value=f'{info.e_machine} ({isa.value})',
                weight=0.95,
                details={'e_machine': info.e_machine, 'isa': isa.value}
            ))

        # EI_CLASS
        if info.ei_class in (1, 2):
            bits = 32 if info.ei_class == 1 else 64
            evidence.append(Evidence(
                type=EvidenceType.HEADER_FIELD,
                field='ei_class',
                value=f'{bits}-bit',
                weight=0.95,
                details={'ei_class': info.ei_class, 'bits': bits}
            ))

        # EI_DATA
        if info.ei_data in (1, 2):
            endian = 'little' if info.ei_data == 1 else 'big'
            evidence.append(Evidence(
                type=EvidenceType.HEADER_FIELD,
                field='ei_data',
                value=endian,
                weight=0.9,
                details={'ei_data': info.ei_data, 'endian': endian}
            ))

        # EI_OSABI
        if info.ei_osabi in ELF_OSABI_MAP:
            abi = ELF_OSABI_MAP[info.ei_osabi]
            evidence.append(Evidence(
                type=EvidenceType.HEADER_FIELD,
                field='ei_osabi',
                value=f'{info.ei_osabi} ({abi.value})',
                weight=0.8,
                details={'ei_osabi': info.ei_osabi, 'abi': abi.value}
            ))

        # e_type
        if info.e_type in ELF_TYPE_MAP:
            ftype = ELF_TYPE_MAP[info.e_type]
            evidence.append(Evidence(
                type=EvidenceType.HEADER_FIELD,
                field='e_type',
                value=f'{info.e_type} ({ftype.value})',
                weight=0.85,
                details={'e_type': info.e_type, 'filetype': ftype.value}
            ))

    elif format_type == FormatType.PE and isinstance(info, PeInfo):
        # Machine
        if info.machine in PE_MACHINE_MAP:
            isa = PE_MACHINE_MAP[info.machine]
            evidence.append(Evidence(
                type=EvidenceType.HEADER_FIELD,
                field='Machine',
                value=f'0x{info.machine:04x} ({isa.value})',
                weight=0.95,
                details={'machine': info.machine, 'isa': isa.value}
            ))

        # OptionalHeader Magic
        if info.opt_magic in (0x10b, 0x20b):
            bits = 32 if info.opt_magic == 0x10b else 64
            evidence.append(Evidence(
                type=EvidenceType.HEADER_FIELD,
                field='OptionalHeader.Magic',
                value=f'0x{info.opt_magic:04x} ({bits}-bit)',
                weight=0.95,
                details={'magic': info.opt_magic, 'bits': bits}
            ))

        # Subsystem
        if info.subsystem in PE_SUBSYSTEM_MAP:
            subsystem = PE_SUBSYSTEM_MAP[info.subsystem]
            evidence.append(Evidence(
                type=EvidenceType.HEADER_FIELD,
                field='Subsystem',
                value=f'{info.subsystem} ({subsystem})',
                weight=0.7,
                details={'subsystem': info.subsystem, 'name': subsystem}
            ))

        # Characteristics -> filetype
        if info.characteristics & 0x2000:
            ftype = FileType.SHARED_LIB
        elif info.characteristics & 0x0002:
            ftype = FileType.EXECUTABLE
        else:
            ftype = FileType.OBJECT
        evidence.append(Evidence(
            type=EvidenceType.HEADER_FIELD,
            field='Characteristics',
            value=f'0x{info.characteristics:04x} ({ftype.value})',
            weight=0.8,
            details={'characteristics': info.characteristics, 'filetype': ftype.value}
        ))

    elif format_type == FormatType.MACHO and isinstance(info, MachoInfo):
        # cputype/cpusubtype
        key = (info.cputype, info.cpusubtype)
        if key in MACHO_CPUTYPE_MAP:
            isa, bits = MACHO_CPUTYPE_MAP[key]
            evidence.append(Evidence(
                type=EvidenceType.HEADER_FIELD,
                field='cputype',
                value=f'0x{info.cputype:08x}/0x{info.cpusubtype:08x} ({isa.value}, {bits}-bit)',
                weight=0.95,
                details={'cputype': info.cputype, 'cpusubtype': info.cpusubtype, 'isa': isa.value, 'bits': bits}
            ))

        # filetype
        if info.filetype_val in MACHO_FILETYPE_MAP:
            ftype = MACHO_FILETYPE_MAP[info.filetype_val]
            evidence.append(Evidence(
                type=EvidenceType.HEADER_FIELD,
                field='filetype',
                value=f'0x{info.filetype_val:x} ({ftype.value})',
                weight=0.85,
                details={'filetype': info.filetype_val, 'ftype': ftype.value}
            ))

        # Magic -> bits
        if info.magic in (0xFEEDFACE, 0xCEFAEDFE):
            bits = 32
        elif info.magic in (0xFEEDFACF, 0xCFFEEDFE):
            bits = 64
        else:
            bits = None
        if bits:
            evidence.append(Evidence(
                type=EvidenceType.HEADER_FIELD,
                field='magic',
                value=f'0x{info.magic:08x} ({bits}-bit)',
                weight=0.95,
                details={'magic': info.magic, 'bits': bits}
            ))

    elif format_type == FormatType.COFF_OBJ and isinstance(info, CoffInfo):
        if info.machine in PE_MACHINE_MAP:
            isa = PE_MACHINE_MAP[info.machine]
            evidence.append(Evidence(
                type=EvidenceType.HEADER_FIELD,
                field='Machine',
                value=f'0x{info.machine:04x} ({isa.value})',
                weight=0.9,
                details={'machine': info.machine, 'isa': isa.value}
            ))

    return evidence


# ============================================================================
# Main Evidence Collection Function
# ============================================================================

def collect_evidence(data: bytes, probe_result: ProbeResult, header_info: Any,
                      is_minimal: bool = False) -> EvidenceCollection:
    """
    Collect all evidence for a binary.

    Args:
        data: Raw binary data
        probe_result: Result from probe()
        header_info: Parsed header info (ElfInfo, PeInfo, MachoInfo, etc.)
        is_minimal: Whether binary appears minimal (stripped, no dynamic info)

    Returns:
        EvidenceCollection with all gathered evidence
    """
    collection = EvidenceCollection()
    fmt = probe_result.format

    # Header field evidence (always highest priority)
    collection.header_field = collect_header_evidence(fmt, header_info)

    # Section pattern evidence
    sections = getattr(header_info, 'sections', [])
    collection.section_pattern = collect_section_evidence(fmt, sections)

    # Instruction pattern evidence
    entry_point = 0
    bits = getattr(header_info, 'bits', None)
    isa = getattr(header_info, 'isa', ISA.UNKNOWN)
    endian = getattr(header_info, 'endian', Endian.LITTLE)

    if fmt == FormatType.ELF and isinstance(header_info, ElfInfo):
        entry_point = header_info.e_entry
    elif fmt == FormatType.PE and isinstance(header_info, PeInfo):
        entry_point = header_info.entry_rva
        # Convert RVA to offset
        for sec in header_info.sections:
            if sec.get('virtual_address', 0) <= entry_point < sec.get('virtual_address', 0) + sec.get('virtual_size', 0):
                entry_point = sec.get('pointer_to_raw_data', 0) + (entry_point - sec.get('virtual_address', 0))
                break
    elif fmt == FormatType.MACHO and isinstance(header_info, MachoInfo):
        if header_info.entry_point is not None:
            entry_point = header_info.entry_point
            # Find segment containing entry point
            for seg in header_info.segments:
                if seg.get('vmaddr', 0) <= entry_point < seg.get('vmaddr', 0) + seg.get('vmsize', 0):
                    entry_point = seg.get('fileoff', 0) + (entry_point - seg.get('vmaddr', 0))
                    break

    if entry_point > 0 and entry_point < len(data):
        collection.instruction_pattern = sample_instructions(
            data, entry_point, isa=isa, bits=bits, endian=endian
        )

    # Relocation evidence
    relocations = getattr(header_info, 'relocations', [])
    collection.relocation_type = collect_relocation_evidence(fmt, relocations, isa)

    # Dynamic link evidence
    collection.dynamic_link = collect_dynamic_link_evidence(fmt, header_info)

    # Heuristic evidence
    collection.heuristic = collect_heuristic_evidence(data, fmt, header_info, probe_result)

    return collection


# ============================================================================
# Confidence Computation
# ============================================================================

def compute_confidence(evidence_collection: EvidenceCollection,
                        weights: Optional[Dict[EvidenceType, float]] = None,
                        is_packed: bool = False) -> float:
    """
    Compute overall confidence from evidence collection.

    Args:
        evidence_collection: Collected evidence
        weights: Custom weights (uses EVIDENCE_WEIGHTS if None)
        is_packed: Whether binary is packed (reduces confidence)

    Returns:
        Confidence score 0.0 to 1.0
    """
    if weights is None:
        weights = EVIDENCE_WEIGHTS

    # For each evidence type, take the maximum weight among evidences of that type
    type_max_weight: Dict[EvidenceType, float] = {}
    for etype in EvidenceType:
        evidences = evidence_collection.by_type(etype)
        if evidences:
            type_max_weight[etype] = max(e.weight for e in evidences)

    # Weighted sum - normalize by weights of types that have evidence (per design spec)
    total_weight = sum(weights[etype] for etype in type_max_weight if etype in weights)
    if total_weight == 0:
        return 0.0

    matched_weight = sum(weights[etype] * type_max_weight[etype]
                         for etype in type_max_weight if etype in weights)

    confidence = matched_weight / total_weight

    # Apply packed penalty
    if is_packed:
        confidence *= 0.5

    return min(1.0, max(0.0, confidence))


def get_confidence_level(confidence: float) -> str:
    """Get confidence level string."""
    if confidence >= 0.85:
        return "high"
    elif confidence >= 0.60:
        return "medium"
    else:
        return "low"


# ============================================================================
# Result Aggregation
# ============================================================================

def aggregate_result(probe_result: ProbeResult, header_info: Any,
                     evidence_collection: EvidenceCollection,
                     confidence: float) -> Dict[str, Any]:
    """Aggregate all information into final result dictionary."""
    fmt = probe_result.format

    # Base result
    result = {
        'format': fmt.value,
        'isa': getattr(header_info, 'isa', ISA.UNKNOWN).value,
        'bits': getattr(header_info, 'bits', None),
        'endian': getattr(header_info, 'endian', Endian.LITTLE).value if hasattr(header_info, 'endian') else None,
        'abi': getattr(header_info, 'abi', ABI.UNKNOWN).value,
        'filetype': getattr(header_info, 'filetype', FileType.UNKNOWN).value,
        'confidence': round(confidence, 4),
        'evidence': [],
        'warnings': list(probe_result.warnings),
        'partial': False,
        'raw_fields': getattr(header_info, 'raw_fields', {}),
    }

    # Convert evidence to serializable format
    for ev in evidence_collection.all_evidence():
        result['evidence'].append({
            'type': ev.type.value,
            'field': ev.field,
            'value': ev.value,
            'weight': round(ev.weight, 4),
            'details': ev.details,
        })

    # Add packed warning if detected
    for ev in evidence_collection.heuristic:
        if ev.details.get('packed_suspected') or ev.details.get('packer'):
            if 'packed' not in result['warnings']:
                result['warnings'].append('packed')

    # Handle multi-arch formats
    if fmt in (FormatType.MACHO_FAT, FormatType.AR):
        result['format'] = 'MACHO_FAT' if fmt == FormatType.MACHO_FAT else 'AR'
        result['architectures'] = []
        for arch_probe in probe_result.architectures:
            if arch_probe.format != FormatType.UNKNOWN:
                # For fat binary, header_info is a list
                arch_header = None
                if isinstance(header_info, list):
                    for hi in header_info:
                        if hasattr(hi, 'raw_fields') and hi.raw_fields.get('cputype') == arch_probe.raw_data.get('cputype'):
                            arch_header = hi
                            break
                if arch_header:
                    arch_evidence = collect_evidence(b'', arch_probe, arch_header)
                    arch_confidence = compute_confidence(arch_evidence)
                    arch_result = aggregate_result(arch_probe, arch_header, arch_evidence, arch_confidence)
                    result['architectures'].append({
                        'offset': arch_probe.offset,
                        'size': arch_probe.size,
                        'result': arch_result,
                    })

    return result