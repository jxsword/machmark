"""Header parsing facade.

Re-exports format parsers and shared data classes so that
`machmark.header` continues to provide the full header-parsing API.

Internal implementations live in `machmark.formats.*` and shared
enums/mapping tables in `machmark.types`.
"""

from __future__ import annotations
from typing import Any, List, Union

from machmark.types import (
    ISA, ABI, Endian, FileType,
    ELF_MACHINE_MAP, ELF_OSABI_MAP, ELF_TYPE_MAP,
    ELF_SHT_NULL, ELF_SHT_PROGBITS, ELF_SHT_SYMTAB, ELF_SHT_STRTAB,
    ELF_SHT_RELA, ELF_SHT_HASH, ELF_SHT_DYNAMIC, ELF_SHT_NOTE,
    ELF_SHT_NOBITS, ELF_SHT_REL, ELF_SHT_SHLIB, ELF_SHT_DYNSYM,
    PE_MACHINE_MAP, PE_OPT_MAGIC_PE32, PE_OPT_MAGIC_PE32_PLUS,
    PE_SUBSYSTEM_MAP, PE_CHARACTERISTICS_EXECUTABLE, PE_CHARACTERISTICS_DLL,
    CPU_TYPE_X86, CPU_TYPE_X86_64, CPU_TYPE_ARM, CPU_TYPE_ARM64,
    CPU_TYPE_MIPS, CPU_TYPE_RISCV64, CPU_TYPE_LOONGARCH64,
    MACHO_CPUTYPE_MAP, MACHO_FILETYPE_MAP,
    LC_SEGMENT, LC_SYMTAB, LC_SYMSEG, LC_THREAD, LC_UNIXTHREAD,
    LC_LOADFVMLIB, LC_IDFVMLIB, LC_IDENT, LC_FVMFILE, LC_PREPAGE,
    LC_DYSYMTAB, LC_LOAD_DYLIB, LC_ID_DYLIB,
    LC_LOAD_DYLINKER, LC_ID_DYLINKER, LC_PREBOUND_DYLIB,
    LC_ROUTINES, LC_SUB_FRAMEWORK, LC_SUB_UMBRELLA, LC_SUB_CLIENT,
    LC_SUB_LIBRARY, LC_TWOLEVEL_HINTS, LC_PREBIND_CKSUM,
    LC_LOAD_WEAK_DYLIB, LC_SEGMENT_64, LC_ROUTINES_64, LC_UUID,
    LC_SEGMENT_SPLIT_INFO, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB,
    LC_ENCRYPTION_INFO, LC_DYLD_INFO, LC_DYLD_INFO_ONLY,
    LC_LOAD_UPWARD_DYLIB, LC_VERSION_MIN_MACOSX, LC_VERSION_MIN_IPHONEOS,
    LC_FUNCTION_STARTS, LC_DYLD_ENVIRONMENT, LC_MAIN, LC_DATA_IN_CODE,
    LC_SOURCE_VERSION, LC_DYLIB_CODE_SIGN_DRS, LC_ENCRYPTION_INFO_64,
    LC_LINKER_OPTION, LC_LINKER_OPTIMIZATION_HINT,
    LC_VERSION_MIN_TVOS, LC_VERSION_MIN_WATCHOS, LC_NOTE, LC_BUILD_VERSION,
)
from machmark.probe import FormatType, ProbeResult
from machmark.formats.elf import (
    ElfInfo, parse_elf, parse_elf_program_headers, parse_elf_dynamic,
    parse_elf_notes, parse_elf_section_headers, parse_elf_relocations,
    determine_elf_abi,
)
from machmark.formats.pe import (
    PeInfo, parse_pe, parse_pe_data_directories, parse_pe_imports,
    parse_pe_exports, parse_pe_sections,
)
from machmark.formats.macho import (
    MachoInfo, parse_macho, parse_macho_load_commands,
    parse_macho_segment32, parse_macho_segment64, parse_macho_dylib,
    parse_macho_id_dylib, parse_macho_version_min, parse_macho_build_version,
    parse_macho_main, parse_macho_unixthread, parse_macho_uuid,
    parse_macho_code_signature, parse_macho_rpath, parse_macho_source_version,
    parse_macho_dyld_info, parse_macho_symtab, parse_macho_dysymtab,
)
from machmark.formats.coff import (
    CoffInfo, parse_coff_obj, parse_coff_relocations, parse_coff_symbols,
)


def parse_header(data: bytes, probe_result: ProbeResult) -> Union[ElfInfo, PeInfo, MachoInfo, CoffInfo, List[Any]]:
    """
    Dispatch to appropriate format parser based on probe result.

    Returns parsed header info object.
    """
    fmt = probe_result.format
    offset = probe_result.offset

    if fmt == FormatType.ELF:
        return parse_elf(data, offset)
    elif fmt == FormatType.PE:
        return parse_pe(data, offset)
    elif fmt == FormatType.MACHO:
        return parse_macho(data, offset)
    elif fmt == FormatType.COFF_OBJ:
        return parse_coff_obj(data, offset)
    elif fmt == FormatType.AR:
        # For AR archives, parse each member recursively
        # Re-detect format within each member's actual data range (handles embedded filenames)
        from machmark.probe import detect_format
        results = []
        for arch in probe_result.architectures:
            member_start = arch.offset
            member_end = min(member_start + arch.size, len(data))
            if member_end <= member_start + 4:
                continue
            # Detect format strictly within this member's data range
            actual_format = FormatType.UNKNOWN
            actual_offset = member_start
            for scan_offset in range(member_start, member_end - 4):
                fmt = detect_format(data, scan_offset, scan_depth=4)
                if fmt != FormatType.UNKNOWN:
                    actual_format = fmt
                    actual_offset = scan_offset
                    break
            if actual_format == FormatType.UNKNOWN:
                continue
            # Create adjusted probe result
            adjusted_arch = ProbeResult(
                format=actual_format,
                offset=actual_offset,
                size=member_end - actual_offset,
                raw_data=arch.raw_data
            )
            results.append(parse_header(data, adjusted_arch))
        return results
    elif fmt == FormatType.MACHO_FAT:
        # For fat binary, parse each architecture
        results = []
        for arch in probe_result.architectures:
            if arch.format != FormatType.UNKNOWN:
                results.append(parse_header(data, arch))
        return results
    else:
        return []
