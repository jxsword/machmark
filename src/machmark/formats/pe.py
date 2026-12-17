"""PE/COFF header parser."""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any

from machmark.types import (
    ISA, ABI, Endian, FileType,
    PE_MACHINE_MAP, PE_OPT_MAGIC_PE32, PE_OPT_MAGIC_PE32_PLUS,
    PE_SUBSYSTEM_MAP, PE_CHARACTERISTICS_EXECUTABLE, PE_CHARACTERISTICS_DLL,
)
from machmark._bytes import read_u16, read_u32, read_u64, read_i32, read_i16


@dataclass
class PeInfo:
    """Parsed PE/COFF header information."""
    isa: ISA = ISA.UNKNOWN
    bits: Optional[int] = None
    endian: Endian = Endian.LITTLE
    abi: ABI = ABI.WINDOWS
    filetype: FileType = FileType.UNKNOWN
    machine: int = 0
    n_sections: int = 0
    timestamp: int = 0
    opt_magic: int = 0
    subsystem: int = 0
    dll_characteristics: int = 0
    entry_rva: int = 0
    image_base: int = 0
    section_alignment: int = 0
    file_alignment: int = 0
    imports: List[Dict[str, Any]] = field(default_factory=list)
    exports: List[Dict[str, Any]] = field(default_factory=list)
    sections: List[Dict[str, Any]] = field(default_factory=list)
    relocations: List[Dict[str, Any]] = field(default_factory=list)
    rich_header: Optional[Dict[str, Any]] = None
    raw_fields: Dict[str, Any] = field(default_factory=dict)


# ============================================================================
# PE/COFF Parser
# ============================================================================

def parse_pe(data: bytes, offset: int = 0) -> PeInfo:
    """Parse PE/COFF header and extract key information."""
    info = PeInfo()

    if len(data) < offset + 0x40:
        info.raw_fields['error'] = 'truncated: too small for PE'
        return info

    # Read DOS header e_lfanew
    pe_off = read_u32(data, offset + 0x3c, '<')
    pe_offset = offset + pe_off

    if pe_offset + 4 > len(data) or data[pe_offset:pe_offset+4] != b'PE\0\0':
        info.raw_fields['error'] = 'invalid PE signature'
        return info

    # COFF Header (20 bytes)
    coff_offset = pe_offset + 4
    if coff_offset + 20 > len(data):
        info.raw_fields['error'] = 'truncated COFF header'
        return info

    machine = read_u16(data, coff_offset, '<')
    n_sections = read_u16(data, coff_offset + 2, '<')
    timestamp = read_u32(data, coff_offset + 4, '<')
    symtab_offset = read_u32(data, coff_offset + 8, '<')
    n_symbols = read_u32(data, coff_offset + 12, '<')
    opt_header_size = read_u16(data, coff_offset + 16, '<')
    characteristics = read_u16(data, coff_offset + 18, '<')

    info.machine = machine
    info.n_sections = n_sections
    info.timestamp = timestamp
    info.characteristics = characteristics
    info.raw_fields.update({
        'machine': machine,
        'n_sections': n_sections,
        'timestamp': timestamp,
        'symtab_offset': symtab_offset,
        'n_symbols': n_symbols,
        'opt_header_size': opt_header_size,
        'characteristics': characteristics,
    })

    # Map ISA
    info.isa = PE_MACHINE_MAP.get(machine, ISA.UNKNOWN)

    # Optional Header
    opt_offset = coff_offset + 20
    if opt_header_size > 0 and opt_offset + opt_header_size <= len(data):
        opt_magic = read_u16(data, opt_offset, '<')
        info.opt_magic = opt_magic
        info.bits = 32 if opt_magic == PE_OPT_MAGIC_PE32 else 64 if opt_magic == PE_OPT_MAGIC_PE32_PLUS else None

        if info.bits == 32:
            # PE32 Optional Header (96 bytes standard + data dirs)
            if opt_offset + 96 <= len(data):
                info.entry_rva = read_u32(data, opt_offset + 16, '<')
                info.image_base = read_u32(data, opt_offset + 28, '<')
                info.section_alignment = read_u32(data, opt_offset + 32, '<')
                info.file_alignment = read_u32(data, opt_offset + 36, '<')
                info.subsystem = read_u16(data, opt_offset + 68, '<')
                info.dll_characteristics = read_u16(data, opt_offset + 70, '<')

                # Data directories start at offset 96
                parse_pe_data_directories(data, opt_offset + 96, info)
        else:
            # PE32+ Optional Header (112 bytes standard + data dirs)
            if opt_offset + 112 <= len(data):
                info.entry_rva = read_u32(data, opt_offset + 16, '<')
                info.image_base = read_u64(data, opt_offset + 24, '<')
                info.section_alignment = read_u32(data, opt_offset + 32, '<')
                info.file_alignment = read_u32(data, opt_offset + 36, '<')
                info.subsystem = read_u16(data, opt_offset + 84, '<')
                info.dll_characteristics = read_u16(data, opt_offset + 86, '<')

                # Data directories start at offset 112
                parse_pe_data_directories(data, opt_offset + 112, info)

    # Determine file type
    if characteristics & PE_CHARACTERISTICS_DLL:
        info.filetype = FileType.SHARED_LIB
    elif characteristics & PE_CHARACTERISTICS_EXECUTABLE:
        info.filetype = FileType.EXECUTABLE
    else:
        info.filetype = FileType.OBJECT

    # Parse section table
    sect_offset = opt_offset + opt_header_size
    parse_pe_sections(data, sect_offset, n_sections, info)

    return info


def parse_pe_data_directories(data: bytes, offset: int, info: PeInfo):
    """Parse PE data directories for imports/exports."""
    # 16 data directories, each 8 bytes (RVA + Size)
    for i in range(16):
        dir_offset = offset + i * 8
        if dir_offset + 8 > len(data):
            break
        rva = read_u32(data, dir_offset, '<')
        size = read_u32(data, dir_offset + 4, '<')
        if rva == 0 and size == 0:
            continue

        if i == 1:  # Export Directory
            parse_pe_exports(data, rva, size, info)
        elif i == 2:  # Import Directory
            parse_pe_imports(data, rva, size, info)


def parse_pe_imports(data: bytes, rva: int, size: int, info: PeInfo):
    """Parse PE import directory."""
    # Convert RVA to file offset using section table
    file_offset = rva_to_offset(data, rva, info)
    if file_offset is None:
        return

    # Import directory entries (20 bytes each)
    while file_offset + 20 <= len(data):
        import_rva = read_u32(data, file_offset, '<')
        time_stamp = read_u32(data, file_offset + 4, '<')
        forwarder_chain = read_u32(data, file_offset + 8, '<')
        name_rva = read_u32(data, file_offset + 12, '<')
        iat_rva = read_u32(data, file_offset + 16, '<')

        if import_rva == 0 and time_stamp == 0 and forwarder_chain == 0 and name_rva == 0 and iat_rva == 0:
            break

        # Read DLL name
        name_offset = rva_to_offset(data, name_rva, info)
        dll_name = ""
        if name_offset is not None:
            end = data.find(b'\0', name_offset)
            if end > name_offset:
                dll_name = data[name_offset:end].decode('ascii', errors='ignore')

        info.imports.append({
            'dll': dll_name,
            'import_rva': import_rva,
            'iat_rva': iat_rva,
            'name_rva': name_rva,
        })

        file_offset += 20


def parse_pe_exports(data: bytes, rva: int, size: int, info: PeInfo):
    """Parse PE export directory."""
    file_offset = rva_to_offset(data, rva, info)
    if file_offset is None or file_offset + 40 > len(data):
        return

    # Export directory structure
    flags = read_u32(data, file_offset, '<')
    time_stamp = read_u32(data, file_offset + 4, '<')
    major_ver = read_u16(data, file_offset + 8, '<')
    minor_ver = read_u16(data, file_offset + 10, '<')
    name_rva = read_u32(data, file_offset + 12, '<')
    base = read_u32(data, file_offset + 16, '<')
    n_functions = read_u32(data, file_offset + 20, '<')
    n_names = read_u32(data, file_offset + 24, '<')
    addr_rva = read_u32(data, file_offset + 28, '<')
    name_ptr_rva = read_u32(data, file_offset + 32, '<')
    ord_ptr_rva = read_u32(data, file_offset + 36, '<')

    # Read DLL name
    name_offset = rva_to_offset(data, name_rva, info)
    dll_name = ""
    if name_offset is not None:
        end = data.find(b'\0', name_offset)
        if end > name_offset:
            dll_name = data[name_offset:end].decode('ascii', errors='ignore')

    info.exports.append({
        'dll': dll_name,
        'n_functions': n_functions,
        'n_names': n_names,
        'base': base,
    })


def rva_to_offset(data: bytes, rva: int, info: PeInfo) -> Optional[int]:
    """Convert RVA to file offset using section table."""
    for sec in info.sections:
        sec_rva = sec.get('virtual_address', 0)
        sec_size = sec.get('virtual_size', 0)
        sec_raw = sec.get('pointer_to_raw_data', 0)
        if sec_rva <= rva < sec_rva + sec_size:
            return sec_raw + (rva - sec_rva)
    return None


def parse_pe_sections(data: bytes, offset: int, n_sections: int, info: PeInfo):
    """Parse PE section table."""
    for i in range(n_sections):
        sec_offset = offset + i * 40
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

