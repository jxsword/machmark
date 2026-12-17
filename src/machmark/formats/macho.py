"""Mach-O header parser."""

from __future__ import annotations
import struct
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any

from machmark.types import (
    ISA, ABI, Endian, FileType,
    CPU_TYPE_X86, CPU_TYPE_X86_64, CPU_TYPE_ARM, CPU_TYPE_ARM64,
    CPU_TYPE_MIPS, CPU_TYPE_RISCV64, CPU_TYPE_LOONGARCH64,
    MACHO_CPUTYPE_MAP, MACHO_FILETYPE_MAP,
    LC_SEGMENT, LC_SYMTAB, LC_DYSYMTAB, LC_LOAD_DYLIB, LC_ID_DYLIB,
    LC_LOAD_DYLINKER, LC_ID_DYLINKER, LC_SEGMENT_64, LC_UUID,
    LC_VERSION_MIN_MACOSX, LC_VERSION_MIN_IPHONEOS, LC_VERSION_MIN_TVOS,
    LC_VERSION_MIN_WATCHOS, LC_BUILD_VERSION, LC_MAIN, LC_SOURCE_VERSION,
    LC_DYLD_INFO, LC_DYLD_INFO_ONLY, LC_RPATH, LC_CODE_SIGNATURE,
    LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB,
    LC_UNIXTHREAD,
)
from machmark._bytes import read_u16, read_u32, read_u64, read_i32, read_i16


@dataclass
class MachoInfo:
    """Parsed Mach-O header information."""
    isa: ISA = ISA.UNKNOWN
    bits: Optional[int] = None
    endian: Endian = Endian.LITTLE
    abi: ABI = ABI.MACOS
    filetype: FileType = FileType.UNKNOWN
    magic: int = 0
    cputype: int = 0
    cpusubtype: int = 0
    filetype_val: int = 0
    ncmds: int = 0
    sizeofcmds: int = 0
    flags: int = 0
    load_commands: List[Dict[str, Any]] = field(default_factory=list)
    segments: List[Dict[str, Any]] = field(default_factory=list)
    dylibs: List[str] = field(default_factory=list)
    entry_point: Optional[int] = None
    version_min: Optional[Dict[str, Any]] = None
    raw_fields: Dict[str, Any] = field(default_factory=dict)


# ============================================================================
# Mach-O Parser
# ============================================================================

def parse_macho(data: bytes, offset: int = 0) -> MachoInfo:
    """Parse Mach-O header and load commands."""
    info = MachoInfo()

    if len(data) < offset + 28:
        info.raw_fields['error'] = 'truncated Mach-O header'
        return info

    # Read magic bytes directly to determine endianness
    magic_bytes = data[offset:offset+4]
    magic_be = struct.unpack('>I', magic_bytes)[0]
    magic_le = struct.unpack('<I', magic_bytes)[0]

    # Determine endianness from magic
    if magic_be in (0xFEEDFACE, 0xFEEDFACF, 0xCAFEBABE):
        magic = magic_be
        endian = '>'
    elif magic_le in (0xFEEDFACE, 0xFEEDFACF, 0xCAFEBABE):
        magic = magic_le
        endian = '<'
    elif magic_be in (0xCEFAEDFE, 0xCFFEEDFE, 0xBEBAFECA):
        magic = magic_be
        endian = '<'  # These are the byte-swapped versions
    elif magic_le in (0xCEFAEDFE, 0xCFFEEDFE, 0xBEBAFECA):
        magic = magic_le
        endian = '>'
    else:
        info.raw_fields['error'] = f'unknown magic: 0x{magic_be:08x} (be) / 0x{magic_le:08x} (le)'
        return info

    info.magic = magic
    info.bits = 64 if magic in (0xFEEDFACF, 0xCFFEEDFE) else 32
    info.endian = Endian.BIG if endian == '>' else Endian.LITTLE

    cputype = read_u32(data, offset + 4, endian)
    cpusubtype = read_u32(data, offset + 8, endian)
    filetype = read_u32(data, offset + 12, endian)
    ncmds = read_u32(data, offset + 16, endian)
    sizeofcmds = read_u32(data, offset + 20, endian)
    flags = read_u32(data, offset + 24, endian)

    info.cputype = cputype
    info.cpusubtype = cpusubtype
    info.filetype_val = filetype
    info.ncmds = ncmds
    info.sizeofcmds = sizeofcmds
    info.flags = flags

    info.raw_fields.update({
        'magic': magic,
        'cputype': cputype,
        'cpusubtype': cpusubtype,
        'filetype': filetype,
        'ncmds': ncmds,
        'sizeofcmds': sizeofcmds,
        'flags': flags,
    })

    # Map ISA and bits
    isa_bits = MACHO_CPUTYPE_MAP.get((cputype, cpusubtype))
    if isa_bits:
        info.isa, info.bits = isa_bits
    else:
        # Fallback: guess from cputype alone
        if cputype == CPU_TYPE_X86:
            info.isa = ISA.X86
            info.bits = 32
        elif cputype == CPU_TYPE_X86_64:
            info.isa = ISA.X86_64
            info.bits = 64
        elif cputype == CPU_TYPE_ARM:
            info.isa = ISA.ARM32
            info.bits = 32
        elif cputype == CPU_TYPE_ARM64:
            info.isa = ISA.AARCH64
            info.bits = 64
        else:
            info.isa = ISA.UNKNOWN

    # Map file type
    info.filetype = MACHO_FILETYPE_MAP.get(filetype, FileType.UNKNOWN)

    # Parse load commands
    cmd_offset = offset + 28 if info.bits == 32 else offset + 32
    parse_macho_load_commands(data, cmd_offset, sizeofcmds, ncmds, endian, info)

    return info


def parse_macho_load_commands(data: bytes, offset: int, sizeofcmds: int, ncmds: int,
                               endian: str, info: MachoInfo):
    """Parse Mach-O load commands."""
    end_offset = offset + sizeofcmds
    cmd_offset = offset

    for _ in range(ncmds):
        if cmd_offset + 8 > len(data) or cmd_offset + 8 > end_offset:
            break

        cmd = read_u32(data, cmd_offset, endian)
        cmdsize = read_u32(data, cmd_offset + 4, endian)

        if cmdsize < 8 or cmd_offset + cmdsize > len(data) or cmd_offset + cmdsize > end_offset:
            break

        cmd_data = data[cmd_offset:cmd_offset + cmdsize]
        cmd_info = {'cmd': cmd, 'cmdsize': cmdsize}

        if cmd == LC_SEGMENT:
            parse_macho_segment32(cmd_data, endian, info)
        elif cmd == LC_SEGMENT_64:
            parse_macho_segment64(cmd_data, endian, info)
        elif cmd == LC_SYMTAB:
            parse_macho_symtab(cmd_data, endian, info)
        elif cmd == LC_DYSYMTAB:
            parse_macho_dysymtab(cmd_data, endian, info)
        elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB):
            parse_macho_dylib(cmd_data, endian, info)
        elif cmd == LC_ID_DYLIB:
            parse_macho_id_dylib(cmd_data, endian, info)
        elif cmd in (LC_VERSION_MIN_MACOSX, LC_VERSION_MIN_IPHONEOS,
                     LC_VERSION_MIN_TVOS, LC_VERSION_MIN_WATCHOS):
            parse_macho_version_min(cmd_data, endian, info)
        elif cmd == LC_BUILD_VERSION:
            parse_macho_build_version(cmd_data, endian, info)
        elif cmd == LC_MAIN:
            parse_macho_main(cmd_data, endian, info)
        elif cmd == LC_UNIXTHREAD:
            parse_macho_unixthread(cmd_data, endian, info)
        elif cmd == LC_UUID:
            parse_macho_uuid(cmd_data, endian, info)
        elif cmd == LC_CODE_SIGNATURE:
            parse_macho_code_signature(cmd_data, endian, info)
        elif cmd == LC_RPATH:
            parse_macho_rpath(cmd_data, endian, info)
        elif cmd == LC_SOURCE_VERSION:
            parse_macho_source_version(cmd_data, endian, info)
        elif cmd == LC_DYLD_INFO or cmd == LC_DYLD_INFO_ONLY:
            parse_macho_dyld_info(cmd_data, endian, info)

        info.load_commands.append(cmd_info)
        cmd_offset += cmdsize


def parse_macho_segment32(cmd_data: bytes, endian: str, info: MachoInfo):
    """Parse 32-bit segment load command."""
    if len(cmd_data) < 56:
        return
    segname = cmd_data[8:24].rstrip(b'\0').decode('ascii', errors='ignore')
    vmaddr = read_u32(cmd_data, 24, endian)
    vmsize = read_u32(cmd_data, 28, endian)
    fileoff = read_u32(cmd_data, 32, endian)
    filesize = read_u32(cmd_data, 36, endian)
    maxprot = read_u32(cmd_data, 40, endian)
    initprot = read_u32(cmd_data, 44, endian)
    nsects = read_u32(cmd_data, 48, endian)
    flags = read_u32(cmd_data, 52, endian)

    seg_info = {
        'cmd': LC_SEGMENT,
        'segname': segname,
        'vmaddr': vmaddr,
        'vmsize': vmsize,
        'fileoff': fileoff,
        'filesize': filesize,
        'maxprot': maxprot,
        'initprot': initprot,
        'nsects': nsects,
        'flags': flags,
        'sections': [],
    }

    # Parse sections
    sect_offset = 56
    for _ in range(nsects):
        if sect_offset + 68 > len(cmd_data):
            break
        sectname = cmd_data[sect_offset:sect_offset+16].rstrip(b'\0').decode('ascii', errors='ignore')
        segname2 = cmd_data[sect_offset+16:sect_offset+32].rstrip(b'\0').decode('ascii', errors='ignore')
        addr = read_u32(cmd_data, sect_offset + 32, endian)
        size = read_u32(cmd_data, sect_offset + 36, endian)
        offset = read_u32(cmd_data, sect_offset + 40, endian)
        align = read_u32(cmd_data, sect_offset + 44, endian)
        reloff = read_u32(cmd_data, sect_offset + 48, endian)
        nreloc = read_u32(cmd_data, sect_offset + 52, endian)
        flags = read_u32(cmd_data, sect_offset + 56, endian)
        reserved1 = read_u32(cmd_data, sect_offset + 60, endian)
        reserved2 = read_u32(cmd_data, sect_offset + 64, endian)

        seg_info['sections'].append({
            'sectname': sectname,
            'segname': segname2,
            'addr': addr,
            'size': size,
            'offset': offset,
            'align': align,
            'reloff': reloff,
            'nreloc': nreloc,
            'flags': flags,
        })
        sect_offset += 68

    info.segments.append(seg_info)


def parse_macho_segment64(cmd_data: bytes, endian: str, info: MachoInfo):
    """Parse 64-bit segment load command."""
    if len(cmd_data) < 72:
        return
    segname = cmd_data[8:24].rstrip(b'\0').decode('ascii', errors='ignore')
    vmaddr = read_u64(cmd_data, 24, endian)
    vmsize = read_u64(cmd_data, 32, endian)
    fileoff = read_u64(cmd_data, 40, endian)
    filesize = read_u64(cmd_data, 48, endian)
    maxprot = read_u32(cmd_data, 56, endian)
    initprot = read_u32(cmd_data, 60, endian)
    nsects = read_u32(cmd_data, 64, endian)
    flags = read_u32(cmd_data, 68, endian)

    seg_info = {
        'cmd': LC_SEGMENT_64,
        'segname': segname,
        'vmaddr': vmaddr,
        'vmsize': vmsize,
        'fileoff': fileoff,
        'filesize': filesize,
        'maxprot': maxprot,
        'initprot': initprot,
        'nsects': nsects,
        'flags': flags,
        'sections': [],
    }

    # Parse sections
    sect_offset = 72
    for _ in range(nsects):
        if sect_offset + 80 > len(cmd_data):
            break
        sectname = cmd_data[sect_offset:sect_offset+16].rstrip(b'\0').decode('ascii', errors='ignore')
        segname2 = cmd_data[sect_offset+16:sect_offset+32].rstrip(b'\0').decode('ascii', errors='ignore')
        addr = read_u64(cmd_data, sect_offset + 32, endian)
        size = read_u64(cmd_data, sect_offset + 40, endian)
        offset = read_u32(cmd_data, sect_offset + 48, endian)
        align = read_u32(cmd_data, sect_offset + 52, endian)
        reloff = read_u32(cmd_data, sect_offset + 56, endian)
        nreloc = read_u32(cmd_data, sect_offset + 60, endian)
        flags = read_u32(cmd_data, sect_offset + 64, endian)
        reserved1 = read_u32(cmd_data, sect_offset + 68, endian)
        reserved2 = read_u32(cmd_data, sect_offset + 72, endian)
        reserved3 = read_u32(cmd_data, sect_offset + 76, endian)

        seg_info['sections'].append({
            'sectname': sectname,
            'segname': segname2,
            'addr': addr,
            'size': size,
            'offset': offset,
            'align': align,
            'reloff': reloff,
            'nreloc': nreloc,
            'flags': flags,
        })
        sect_offset += 80

    info.segments.append(seg_info)


def parse_macho_dylib(cmd_data: bytes, endian: str, info: MachoInfo):
    """Parse dylib load command."""
    if len(cmd_data) < 24:
        return
    name_offset = read_u32(cmd_data, 8, endian)
    timestamp = read_u32(cmd_data, 12, endian)
    current_version = read_u32(cmd_data, 16, endian)
    compatibility_version = read_u32(cmd_data, 20, endian)

    # Name follows the struct
    if name_offset < len(cmd_data):
        name_data = cmd_data[name_offset:]
        end = name_data.find(b'\0')
        if end > 0:
            name = name_data[:end].decode('ascii', errors='ignore')
            info.dylibs.append(name)


def parse_macho_id_dylib(cmd_data: bytes, endian: str, info: MachoInfo):
    """Parse dylib ID command."""
    parse_macho_dylib(cmd_data, endian, info)


def parse_macho_version_min(cmd_data: bytes, endian: str, info: MachoInfo):
    """Parse version min command."""
    if len(cmd_data) < 16:
        return
    version = read_u32(cmd_data, 8, endian)
    sdk = read_u32(cmd_data, 12, endian)
    info.version_min = {'version': version, 'sdk': sdk}


def parse_macho_build_version(cmd_data: bytes, endian: str, info: MachoInfo):
    """Parse build version command (newer than version_min)."""
    if len(cmd_data) < 24:
        return
    platform = read_u32(cmd_data, 8, endian)
    minos = read_u32(cmd_data, 12, endian)
    sdk = read_u32(cmd_data, 16, endian)
    ntools = read_u32(cmd_data, 20, endian)
    info.version_min = {'platform': platform, 'minos': minos, 'sdk': sdk, 'ntools': ntools}


def parse_macho_main(cmd_data: bytes, endian: str, info: MachoInfo):
    """Parse LC_MAIN entry point command."""
    if len(cmd_data) < 24:
        return
    entryoff = read_u64(cmd_data, 8, endian)
    stacksize = read_u64(cmd_data, 16, endian)
    info.entry_point = entryoff


def parse_macho_unixthread(cmd_data: bytes, endian: str, info: MachoInfo):
    """Parse LC_UNIXTHREAD command for entry point."""
    # Thread state follows - architecture dependent
    # Simplified: just note it exists
    pass


def parse_macho_uuid(cmd_data: bytes, endian: str, info: MachoInfo):
    """Parse LC_UUID command."""
    if len(cmd_data) < 24:
        return
    uuid_bytes = cmd_data[8:24]
    info.raw_fields['uuid'] = uuid_bytes.hex()


def parse_macho_code_signature(cmd_data: bytes, endian: str, info: MachoInfo):
    """Parse LC_CODE_SIGNATURE command."""
    if len(cmd_data) < 16:
        return
    dataoff = read_u32(cmd_data, 8, endian)
    datasize = read_u32(cmd_data, 12, endian)
    info.raw_fields['code_signature'] = {'offset': dataoff, 'size': datasize}


def parse_macho_rpath(cmd_data: bytes, endian: str, info: MachoInfo):
    """Parse LC_RPATH command."""
    if len(cmd_data) < 12:
        return
    path_offset = read_u32(cmd_data, 8, endian)
    if path_offset < len(cmd_data):
        path_data = cmd_data[path_offset:]
        end = path_data.find(b'\0')
        if end > 0:
            path = path_data[:end].decode('ascii', errors='ignore')
            info.raw_fields.setdefault('rpaths', []).append(path)


def parse_macho_source_version(cmd_data: bytes, endian: str, info: MachoInfo):
    """Parse LC_SOURCE_VERSION command."""
    if len(cmd_data) < 16:
        return
    version = read_u64(cmd_data, 8, endian)
    info.raw_fields['source_version'] = version


def parse_macho_dyld_info(cmd_data: bytes, endian: str, info: MachoInfo):
    """Parse LC_DYLD_INFO command."""
    if len(cmd_data) < 48:
        return
    info.raw_fields['dyld_info'] = {
        'rebase_off': read_u32(cmd_data, 8, endian),
        'rebase_size': read_u32(cmd_data, 12, endian),
        'bind_off': read_u32(cmd_data, 16, endian),
        'bind_size': read_u32(cmd_data, 20, endian),
        'weak_bind_off': read_u32(cmd_data, 24, endian),
        'weak_bind_size': read_u32(cmd_data, 28, endian),
        'lazy_bind_off': read_u32(cmd_data, 32, endian),
        'lazy_bind_size': read_u32(cmd_data, 36, endian),
        'export_off': read_u32(cmd_data, 40, endian),
        'export_size': read_u32(cmd_data, 44, endian),
    }


def parse_macho_symtab(cmd_data: bytes, endian: str, info: MachoInfo):
    """Parse LC_SYMTAB command."""
    if len(cmd_data) < 24:
        return
    info.raw_fields['symtab'] = {
        'symoff': read_u32(cmd_data, 8, endian),
        'nsyms': read_u32(cmd_data, 12, endian),
        'stroff': read_u32(cmd_data, 16, endian),
        'strsize': read_u32(cmd_data, 20, endian),
    }


def parse_macho_dysymtab(cmd_data: bytes, endian: str, info: MachoInfo):
    """Parse LC_DYSYMTAB command."""
    # Many fields - simplified
    pass

