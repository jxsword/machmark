"""COFF object file parser."""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any

from machmark.types import ISA, ABI, Endian, FileType, PE_MACHINE_MAP
from machmark._bytes import read_u16, read_u32, read_u64, read_i32, read_i16


@dataclass
class CoffInfo:
    """Parsed COFF object file information."""
    isa: ISA = ISA.UNKNOWN
    bits: Optional[int] = None
    endian: Endian = Endian.LITTLE
    abi: ABI = ABI.UNKNOWN
    filetype: FileType = FileType.OBJECT
    machine: int = 0
    n_sections: int = 0
    timestamp: int = 0
    symtab_offset: int = 0
    n_symbols: int = 0
    opt_header_size: int = 0
    characteristics: int = 0
    sections: List[Dict[str, Any]] = field(default_factory=list)
    symbols: List[Dict[str, Any]] = field(default_factory=list)
    relocations: List[Dict[str, Any]] = field(default_factory=list)
    raw_fields: Dict[str, Any] = field(default_factory=dict)


# ============================================================================
# COFF Object File Parser (no PE signature)
# ============================================================================

def parse_coff_obj(data: bytes, offset: int = 0) -> CoffInfo:
    """Parse COFF object file (no MZ/PE signature)."""
    info = CoffInfo()

    if len(data) < offset + 20:
        info.raw_fields['error'] = 'truncated COFF header'
        return info

    machine = read_u16(data, offset, '<')
    n_sections = read_u16(data, offset + 2, '<')
    timestamp = read_u32(data, offset + 4, '<')
    symtab_offset = read_u32(data, offset + 8, '<')
    n_symbols = read_u32(data, offset + 12, '<')
    opt_header_size = read_u16(data, offset + 16, '<')
    characteristics = read_u16(data, offset + 18, '<')

    info.machine = machine
    info.n_sections = n_sections
    info.timestamp = timestamp
    info.symtab_offset = symtab_offset
    info.n_symbols = n_symbols
    info.opt_header_size = opt_header_size
    info.characteristics = characteristics

    info.isa = PE_MACHINE_MAP.get(machine, ISA.UNKNOWN)
    info.bits = 32  # COFF objects are typically 32-bit
    info.filetype = FileType.OBJECT

    info.raw_fields.update({
        'machine': machine,
        'n_sections': n_sections,
        'timestamp': timestamp,
        'symtab_offset': symtab_offset,
        'n_symbols': n_symbols,
        'opt_header_size': opt_header_size,
        'characteristics': characteristics,
    })

    # Parse sections
    sect_offset = offset + 20 + opt_header_size
    for i in range(n_sections):
        sec_offset = sect_offset + i * 40
        if sec_offset + 40 > len(data):
            break

        name = data[sec_offset:sec_offset+8].rstrip(b'\0').decode('ascii', errors='ignore')
        virtual_size = read_u32(data, sec_offset + 8, '<')
        virtual_address = read_u32(data, sec_offset + 12, '<')
        raw_size = read_u32(data, sec_offset + 16, '<')
        raw_offset = read_u32(data, sec_offset + 20, '<')
        reloc_ptr = read_u32(data, sec_offset + 24, '<')
        line_ptr = read_u32(data, sec_offset + 28, '<')
        n_reloc = read_u16(data, sec_offset + 32, '<')
        n_line = read_u16(data, sec_offset + 34, '<')
        characteristics = read_u32(data, sec_offset + 36, '<')

        info.sections.append({
            'name': name,
            'virtual_size': virtual_size,
            'virtual_address': virtual_address,
            'size_of_raw_data': raw_size,
            'pointer_to_raw_data': raw_offset,
            'pointer_to_relocations': reloc_ptr,
            'pointer_to_linenumbers': line_ptr,
            'n_relocations': n_reloc,
            'n_linenumbers': n_line,
            'characteristics': characteristics,
        })

        # Parse relocations if present
        if n_reloc > 0 and reloc_ptr > 0:
            parse_coff_relocations(data, reloc_ptr, n_reloc, info)

    # Parse symbol table
    if n_symbols > 0 and symtab_offset > 0:
        parse_coff_symbols(data, symtab_offset, n_symbols, info)

    return info


def parse_coff_relocations(data: bytes, offset: int, count: int, info: CoffInfo):
    """Parse COFF relocation entries."""
    for i in range(min(count, 100)):
        rel_offset = offset + i * 10
        if rel_offset + 10 > len(data):
            break

        vaddr = read_u32(data, rel_offset, '<')
        sym_index = read_u32(data, rel_offset + 4, '<')
        r_type = read_u16(data, rel_offset + 8, '<')

        info.relocations.append({
            'vaddr': vaddr,
            'sym_index': sym_index,
            'type': r_type,
        })


def parse_coff_symbols(data: bytes, offset: int, count: int, info: CoffInfo):
    """Parse COFF symbol table."""
    # Simplified - just read names from string table
    # String table starts after symbol array (18 bytes per symbol)
    strtab_offset = offset + count * 18
    if strtab_offset + 4 > len(data):
        return

    strtab_size = read_u32(data, strtab_offset, '<')
    strtab = data[strtab_offset:strtab_offset + strtab_size]

    for i in range(min(count, 100)):
        sym_offset = offset + i * 18
        if sym_offset + 18 > len(data):
            break

        name_bytes = data[sym_offset:sym_offset+8]
        value = read_i32(data, sym_offset + 8, '<')
        section = read_i16(data, sym_offset + 12, '<')
        r_type = read_u16(data, sym_offset + 14, '<')
        storage = data[sym_offset + 16]
        n_aux = data[sym_offset + 17]

        # Handle name
        if name_bytes[:4] == b'\0\0\0\0':
            # Name in string table
            str_offset = read_u32(data, sym_offset + 4, '<')
            if str_offset < len(strtab):
                end = strtab.find(b'\0', str_offset)
                name = strtab[str_offset:end].decode('ascii', errors='ignore') if end > str_offset else strtab[str_offset:].decode('ascii', errors='ignore')
        else:
            name = name_bytes.rstrip(b'\0').decode('ascii', errors='ignore')

        info.symbols.append({
            'name': name,
            'value': value,
            'section': section,
            'type': r_type,
            'storage': storage,
            'n_aux': n_aux,
        })


