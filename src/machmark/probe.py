"""
Magic number detection and format dispatcher with Fat Binary / ar archive recursion.
"""

from __future__ import annotations
import struct
from enum import Enum
from dataclasses import dataclass, field
from typing import Optional, List, Tuple, Union
from pathlib import Path


class FormatType(Enum):
    """Supported binary formats."""
    ELF = "ELF"
    PE = "PE"
    MACHO = "Mach-O"
    MACHO_FAT = "MACHO_FAT"
    COFF_OBJ = "COFF_OBJ"
    AR = "AR"
    UNKNOWN = "UNKNOWN"


@dataclass
class ProbeResult:
    """Result of format detection."""
    format: FormatType
    offset: int = 0
    size: int = 0
    # For multi-arch formats
    architectures: List['ProbeResult'] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    # Raw format-specific data for downstream parsing
    raw_data: dict = field(default_factory=dict)


# Magic number constants
ELF_MAGIC = b'\x7fELF'
MZ_MAGIC = b'MZ'
PE_SIGNATURE = b'PE\0\0'
# Mach-O magic numbers (both endiannesses)
MACHO_MAGIC_32 = b'\xfe\xed\xfa\xce'      # MH_MAGIC (32-bit, big-endian)
MACHO_MAGIC_64 = b'\xfe\xed\xfa\xcf'      # MH_MAGIC_64 (64-bit, big-endian)
MACHO_MAGIC_32_LE = b'\xce\xfa\xed\xfe'   # MH_CIGAM (32-bit, little-endian)
MACHO_MAGIC_64_LE = b'\xcf\xfa\xed\xfe'   # MH_CIGAM_64 (64-bit, little-endian)
MACHO_FAT_MAGIC = b'\xca\xfe\xba\xbe'     # FAT_MAGIC (big endian)
MACHO_FAT_MAGIC_LE = b'\xbe\xba\xfe\xca'  # FAT_CIGAM (little endian)
AR_MAGIC = b'!<arch>\n'


def detect_format(data: bytes, offset: int = 0, scan_depth: int = 256) -> FormatType:
    """
    Detect binary format from magic numbers at given offset.

    Args:
        data: Binary data to inspect
        offset: Offset within data to check
        scan_depth: How many bytes to scan for magic (for AR members with embedded filenames)

    Returns:
        FormatType enum value
    """
    if len(data) < offset + 4:
        return FormatType.UNKNOWN

    # Quick check at exact offset first
    fmt = _detect_format_at_offset(data, offset)
    if fmt != FormatType.UNKNOWN:
        return fmt

    # For AR members, scan forward for magic (handles embedded filenames)
    if scan_depth > 4:
        max_scan = min(offset + scan_depth, len(data) - 4)
        for scan_offset in range(offset + 1, max_scan):
            fmt = _detect_format_at_offset(data, scan_offset)
            if fmt != FormatType.UNKNOWN:
                return fmt

    return FormatType.UNKNOWN


def _detect_format_at_offset(data: bytes, offset: int) -> FormatType:
    """Detect format at exact offset (no scanning)."""
    if len(data) < offset + 4:
        return FormatType.UNKNOWN

    # Check ELF magic
    if data[offset:offset+4] == ELF_MAGIC:
        return FormatType.ELF

    # Check Mach-O magic (32/64 bit) and Fat magic
    magic32 = data[offset:offset+4]
    if magic32 in (MACHO_MAGIC_32, MACHO_MAGIC_64, MACHO_MAGIC_32_LE, MACHO_MAGIC_64_LE):
        return FormatType.MACHO
    if magic32 in (MACHO_FAT_MAGIC, MACHO_FAT_MAGIC_LE):
        return FormatType.MACHO_FAT

    # Check ar archive magic
    if len(data) >= offset + 8 and data[offset:offset+8] == AR_MAGIC:
        return FormatType.AR

    # Check PE/COFF (MZ + PE signature)
    if len(data) >= offset + 2 and data[offset:offset+2] == MZ_MAGIC:
        # Read e_lfanew from DOS header (offset 0x3C)
        if len(data) >= offset + 0x40:
            try:
                pe_off = struct.unpack('<I', data[offset+0x3c:offset+0x40])[0]
                abs_pe_off = offset + pe_off
                if abs_pe_off + 4 <= len(data):
                    pe_sig = data[abs_pe_off:abs_pe_off+4]
                    if pe_sig == PE_SIGNATURE:
                        return FormatType.PE
                    # No PE signature but COFF header present -> COFF object file
                    if abs_pe_off + 20 <= len(data):
                        return FormatType.COFF_OBJ
            except struct.error:
                pass
        # MZ but no valid PE offset -> treat as unknown
        return FormatType.UNKNOWN

    # Check for COFF object file directly (no MZ stub)
    # COFF header: Machine (2), NumberOfSections (2), TimeDateStamp (4),
    # PointerToSymbolTable (4), NumberOfSymbols (4), SizeOfOptionalHeader (2), Characteristics (2)
    # For COFF objects, SizeOfOptionalHeader = 0
    if len(data) >= offset + 20:
        machine = struct.unpack('<H', data[offset:offset+2])[0]
        n_sections = struct.unpack('<H', data[offset+2:offset+4])[0]
        opt_header_size = struct.unpack('<H', data[offset+16:offset+18])[0]
        characteristics = struct.unpack('<H', data[offset+18:offset+20])[0]
        
        # Known machine types
        known_machines = {
            0x14c,   # i386
            0x8664,  # x64
            0x1c0,   # ARM
            0xaa64,  # ARM64
            0x5032,  # RISC-V 32
            0x5064,  # RISC-V 64
            0x6232,  # LoongArch 32
            0x6264,  # LoongArch 64
        }
        
        # COFF object: SizeOfOptionalHeader == 0, reasonable number of sections, known machine
        if machine in known_machines and 1 <= n_sections <= 96 and opt_header_size == 0:
            return FormatType.COFF_OBJ

    return FormatType.UNKNOWN


def read_u16(data: bytes, offset: int, endian: str = '<') -> int:
    """Read unsigned 16-bit integer."""
    return struct.unpack(f'{endian}H', data[offset:offset+2])[0]


def read_u32(data: bytes, offset: int, endian: str = '<') -> int:
    """Read unsigned 32-bit integer."""
    return struct.unpack(f'{endian}I', data[offset:offset+4])[0]


def read_u64(data: bytes, offset: int, endian: str = '<') -> int:
    """Read unsigned 64-bit integer."""
    return struct.unpack(f'{endian}Q', data[offset:offset+8])[0]


def parse_fat_binary(data: bytes, offset: int = 0) -> ProbeResult:
    """
    Parse Mach-O Fat/Universal binary.

    Fat header structure:
    - magic: uint32 (0xCAFEBABE big-endian, 0xBEBAFECA little-endian)
    - nfat_arch: uint32
    - fat_arch[nfat_arch]: each has cputype, cpusubtype, offset, size, align
    """
    if len(data) < offset + 8:
        return ProbeResult(
            format=FormatType.MACHO_FAT,
            offset=offset,
            size=len(data) - offset,
            warnings=["truncated: fat header incomplete"]
        )

    magic = read_u32(data, offset, '>')  # Fat magic is always big-endian
    endian = '>' if magic == 0xCAFEBABE else '<'

    nfat_arch = read_u32(data, offset + 4, endian)

    if len(data) < offset + 8 + nfat_arch * 20:
        return ProbeResult(
            format=FormatType.MACHO_FAT,
            offset=offset,
            size=len(data) - offset,
            warnings=["truncated: fat_arch array incomplete"]
        )

    architectures = []
    arch_offset = offset + 8

    for i in range(nfat_arch):
        if arch_offset + 20 > len(data):
            break

        cputype = read_u32(data, arch_offset, endian)
        cpusubtype = read_u32(data, arch_offset + 4, endian)
        arch_offset_val = read_u32(data, arch_offset + 8, endian)
        arch_size = read_u32(data, arch_offset + 12, endian)
        align = read_u32(data, arch_offset + 16, endian)

        arch_data_offset = offset + arch_offset_val
        arch_data_end = arch_data_offset + arch_size

        if arch_data_end > len(data):
            arch = ProbeResult(
                format=FormatType.MACHO,
                offset=arch_data_offset,
                size=min(arch_size, len(data) - arch_data_offset),
                warnings=["truncated: slice exceeds file bounds"]
            )
        else:
            # Recursively detect format of each slice
            slice_format = detect_format(data, arch_data_offset)
            arch = ProbeResult(
                format=slice_format,
                offset=arch_data_offset,
                size=arch_size,
                raw_data={
                    'cputype': cputype,
                    'cpusubtype': cpusubtype,
                    'align': align,
                }
            )

        architectures.append(arch)
        arch_offset += 20

    return ProbeResult(
        format=FormatType.MACHO_FAT,
        offset=offset,
        size=len(data) - offset,
        architectures=architectures,
        warnings=["fat-binary"] if architectures else ["fat-binary: no valid slices"]
    )


def parse_ar_name(hdr: bytes, data: bytes, base_offset: int) -> str:
    """
    Parse ar member name supporting BSD, GNU, and COFF variants.

    ar_hdr structure (60 bytes):
    - name: 16 bytes (ASCII, space-padded, '/' terminated for special names)
    - date: 12 bytes
    - uid: 6 bytes
    - gid: 6 bytes
    - mode: 8 bytes
    - size: 10 bytes
    - fmag: 2 bytes (`\n`)
    """
    name_field = hdr[:16].decode('ascii', errors='ignore').rstrip()

    # Handle special name formats
    if name_field.startswith('/'):
        if name_field == '/':
            # GNU/SYSV string table - name follows in string table
            return name_field
        elif name_field == '/SYM64/' or name_field.startswith('/'):
            # COFF long names or other variants
            return name_field
        elif name_field[1:].isdigit():
            # BSD 4.4 long name format: /<length>
            try:
                length = int(name_field[1:])
                # Name follows the header
                return data[base_offset + 60:base_offset + 60 + length].decode('ascii', errors='ignore')
            except (ValueError, IndexError):
                pass

    # Handle GNU long filename table (//)
    if name_field == '//':
        return '//'  # String table itself

    # Regular name: trim trailing spaces and slash
    return name_field.rstrip('/').rstrip()


def parse_ar_size(hdr: bytes) -> int:
    """Parse ar member size from header."""
    size_field = hdr[48:58].decode('ascii', errors='ignore').strip()
    try:
        return int(size_field)
    except ValueError:
        return 0


def parse_ar(data: bytes, offset: int = 0, depth: int = 0, max_depth: int = 10,
             visited: Optional[set] = None) -> ProbeResult:
    """
    Parse ar (static library) archive with recursive member processing.

    Args:
        data: Binary data
        offset: Starting offset
        depth: Current recursion depth
        max_depth: Maximum recursion depth
        visited: Set of (offset, size) tuples to detect cycles

    Returns:
        ProbeResult with architectures list containing member results
    """
    if visited is None:
        visited = set()

    if depth > max_depth:
        return ProbeResult(
            format=FormatType.AR,
            offset=offset,
            size=len(data) - offset,
            warnings=[f"max recursion depth ({max_depth}) exceeded"]
        )

    key = (offset, len(data) - offset)
    if key in visited:
        return ProbeResult(
            format=FormatType.AR,
            offset=offset,
            size=len(data) - offset,
            warnings=["cycle detected"]
        )
    visited.add(key)

    if len(data) < offset + 8:
        return ProbeResult(
            format=FormatType.AR,
            offset=offset,
            size=len(data) - offset,
            warnings=["truncated: ar header incomplete"]
        )

    if data[offset:offset+8] != AR_MAGIC:
        return ProbeResult(
            format=FormatType.UNKNOWN,
            offset=offset,
            size=len(data) - offset,
        )

    architectures = []
    warnings = []
    current_offset = offset + 8  # Skip !<arch>\n

    # First pass: find string tables
    string_table = b''           # GNU // table
    bsd_string_table = b''       # BSD #1/ table (from first #1/ member)
    temp_offset = current_offset
    while temp_offset + 60 <= len(data):
        hdr = data[temp_offset:temp_offset+60]
        if hdr[58:60] != b'\n' and hdr[58:60] != b'\x60\n':
            break
        name_field = hdr[:16].decode('ascii', errors='ignore').rstrip()
        size = parse_ar_size(hdr)
        if name_field == '//':
            string_table = data[temp_offset + 60:temp_offset + 60 + size]
            # Don't break, continue to find BSD table
        elif name_field.startswith('#1/') and not bsd_string_table:
            # First #1/ member contains the BSD string table
            bsd_string_table = data[temp_offset + 60:temp_offset + 60 + size]
        temp_offset += 60 + ((size + 1) & ~1)

    # Second pass: parse all members
    current_offset = offset + 8
    while current_offset + 60 <= len(data):
        hdr = data[current_offset:current_offset+60]

        # Check end marker
        if hdr[58:60] != b'\n' and hdr[58:60] != b'\x60\n':
            break

        name_field = hdr[:16].decode('ascii', errors='ignore').rstrip()
        size = parse_ar_size(hdr)

        # Skip special members
        if name_field in ('/', '/SYM64/', '//', '__.SYMDEF', '__.SYMDEF SORTED'):
            current_offset += 60 + ((size + 1) & ~1)
            continue

        # Resolve name (best effort)
        name = name_field.rstrip('/').rstrip()
        if name.startswith('/') and name[1:].isdigit() and string_table:
            # GNU long name: /<offset>
            try:
                str_offset = int(name[1:])
                end = string_table.find(b'/', str_offset)
                if end < 0:
                    end = string_table.find(b'\0', str_offset)
                if end > str_offset:
                    name = string_table[str_offset:end].decode('ascii', errors='ignore')
            except (ValueError, IndexError):
                pass
        elif name.startswith('#1/') and bsd_string_table:
            # BSD long name: #1/<offset> - try to resolve, but don't fail if it doesn't work
            try:
                str_offset = int(name[3:])
                end = bsd_string_table.find(b'/', str_offset)
                if end < 0:
                    end = bsd_string_table.find(b'\0', str_offset)
                if end > str_offset:
                    name = bsd_string_table[str_offset:end].decode('ascii', errors='ignore')
            except (ValueError, IndexError):
                pass

        member_data_offset = current_offset + 60
        member_data_end = member_data_offset + size

        if member_data_end > len(data):
            warnings.append(f"truncated member: {name}")
            member_data = data[member_data_offset:]
            member_size = len(member_data)
        else:
            member_data = data[member_data_offset:member_data_end]
            member_size = size

        # Recursively identify member format - always try to identify regardless of name
        # For AR members, scan up to 256 bytes for magic (handles embedded filenames)
        member_format = detect_format(data, member_data_offset, scan_depth=256)
        if member_format != FormatType.UNKNOWN:
            member_result = ProbeResult(
                format=member_format,
                offset=member_data_offset,
                size=member_size,
                raw_data={'member_name': name}
            )
            architectures.append(member_result)
        else:
            # Even if format unknown, record it for debugging
            warnings.append(f"unknown format member: {name}")
            current_offset += 60 + ((size + 1) & ~1)
            continue

        current_offset += 60 + ((size + 1) & ~1)  # Align to even

    return ProbeResult(
        format=FormatType.AR,
        offset=offset,
        size=len(data) - offset,
        architectures=architectures,
        warnings=warnings + (["ar-archive"] if architectures else ["ar-archive: no valid members"])
    )


def probe(data: bytes, offset: int = 0, depth: int = 0, max_depth: int = 10) -> ProbeResult:
    """
    Main probe entry point - detects format and recursively handles containers.

    Args:
        data: Binary data to analyze
        offset: Starting offset
        depth: Current recursion depth
        max_depth: Maximum recursion depth

    Returns:
        ProbeResult with format and nested architectures
    """
    if len(data) < offset + 4:
        return ProbeResult(
            format=FormatType.UNKNOWN,
            offset=offset,
            size=len(data) - offset,
            warnings=["truncated: less than 4 bytes"]
        )

    fmt = detect_format(data, offset)

    if fmt == FormatType.MACHO_FAT:
        return parse_fat_binary(data, offset)
    elif fmt == FormatType.AR:
        return parse_ar(data, offset, depth, max_depth)
    else:
        return ProbeResult(
            format=fmt,
            offset=offset,
            size=len(data) - offset
        )


def probe_file(path: Union[str, Path]) -> ProbeResult:
    """Probe a file from disk."""
    with open(path, 'rb') as f:
        data = f.read()
    return probe(data)