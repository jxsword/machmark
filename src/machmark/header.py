"""
ELF/PE/Mach-O/COFF header parsing with complete ISA/bits/ABI mapping tables.
"""

from __future__ import annotations
import struct
from enum import Enum
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any, Tuple
from pathlib import Path

from machmark.probe import FormatType, ProbeResult


# ============================================================================
# Enums and Constants
# ============================================================================

class ISA(str, Enum):
    """Instruction Set Architecture."""
    X86 = "x86"
    X86_64 = "x86_64"
    ARM32 = "arm32"
    AARCH64 = "aarch64"
    RISCV32 = "riscv32"
    RISCV64 = "riscv64"
    MIPS32 = "mips32"
    MIPS64 = "mips64"
    LOONGARCH32 = "loongarch32"
    LOONGARCH64 = "loongarch64"
    UNKNOWN = "unknown"


class ABI(str, Enum):
    """Application Binary Interface / OS."""
    LINUX = "linux"
    WINDOWS = "windows"
    MACOS = "macos"
    FREEBSD = "freebsd"
    OPENBSD = "openbsd"
    NETBSD = "netbsd"
    ANDROID = "android"
    UNKNOWN = "unknown"


class Endian(str, Enum):
    """Byte order."""
    LITTLE = "little"
    BIG = "big"


class FileType(str, Enum):
    """Binary file type."""
    EXECUTABLE = "executable"
    SHARED_LIB = "shared-lib"
    STATIC_LIB = "static-lib"
    OBJECT = "object"
    CORE = "core"
    IMPORT_LIB = "import-lib"
    UNKNOWN = "unknown"


# ============================================================================
# ELF Constants and Mapping Tables
# ============================================================================

# ELF e_machine values
ELF_MACHINE_MAP: Dict[int, ISA] = {
    0x00: ISA.UNKNOWN,      # EM_NONE
    0x02: ISA.UNKNOWN,      # EM_SPARC
    0x03: ISA.X86,          # EM_386
    0x08: ISA.MIPS32,       # EM_MIPS (typically 32-bit)
    0x14: ISA.UNKNOWN,      # EM_PPC
    0x16: ISA.UNKNOWN,      # EM_S390
    0x28: ISA.ARM32,        # EM_ARM
    0x2A: ISA.UNKNOWN,      # EM_SH
    0x32: ISA.UNKNOWN,      # EM_SPARCV9
    0x3E: ISA.X86_64,       # EM_X86_64
    0xB7: ISA.AARCH64,      # EM_AARCH64 (183)
    0xF3: ISA.RISCV32,      # EM_RISCV (243) - bits determined by EI_CLASS
    0x102: ISA.LOONGARCH32, # EM_LOONGARCH (258) - bits by EI_CLASS
}

# ELF EI_OSABI values
ELF_OSABI_MAP: Dict[int, ABI] = {
    0x00: ABI.LINUX,        # ELFOSABI_SYSV / Linux
    0x01: ABI.UNKNOWN,      # HP-UX
    0x02: ABI.UNKNOWN,      # NetBSD (sometimes)
    0x03: ABI.LINUX,        # Linux (explicit)
    0x04: ABI.UNKNOWN,      # GNU Hurd
    0x06: ABI.FREEBSD,      # FreeBSD
    0x07: ABI.UNKNOWN,      # Solaris
    0x09: ABI.UNKNOWN,      # AIX
    0x0C: ABI.OPENBSD,      # OpenBSD
    0x10: ABI.NETBSD,       # NetBSD
    0x61: ABI.ANDROID,      # ARM (Android)
    0xFF: ABI.LINUX,        # Linux (alternate)
}

# ELF e_type values
ELF_TYPE_MAP: Dict[int, FileType] = {
    0x00: FileType.UNKNOWN,     # ET_NONE
    0x01: FileType.OBJECT,      # ET_REL
    0x02: FileType.EXECUTABLE,  # ET_EXEC
    0x03: FileType.SHARED_LIB,  # ET_DYN
    0x04: FileType.CORE,        # ET_CORE
}

# ELF section types for evidence
ELF_SHT_NULL = 0
ELF_SHT_PROGBITS = 1
ELF_SHT_SYMTAB = 2
ELF_SHT_STRTAB = 3
ELF_SHT_RELA = 4
ELF_SHT_HASH = 5
ELF_SHT_DYNAMIC = 6
ELF_SHT_NOTE = 7
ELF_SHT_NOBITS = 8
ELF_SHT_REL = 9
ELF_SHT_SHLIB = 10
ELF_SHT_DYNSYM = 11

# ============================================================================
# PE/COFF Constants and Mapping Tables
# ============================================================================

# PE Machine types
PE_MACHINE_MAP: Dict[int, ISA] = {
    0x014c: ISA.X86,          # IMAGE_FILE_MACHINE_I386
    0x0162: ISA.UNKNOWN,      # IMAGE_FILE_MACHINE_R3000
    0x0166: ISA.UNKNOWN,      # IMAGE_FILE_MACHINE_R4000
    0x0168: ISA.UNKNOWN,      # IMAGE_FILE_MACHINE_R10000
    0x0184: ISA.UNKNOWN,      # IMAGE_FILE_MACHINE_WCEMIPSV2
    0x01a2: ISA.UNKNOWN,      # IMAGE_FILE_MACHINE_ALPHA
    0x01a6: ISA.UNKNOWN,      # IMAGE_FILE_MACHINE_SH3
    0x01a8: ISA.UNKNOWN,      # IMAGE_FILE_MACHINE_SH4
    0x01c0: ISA.ARM32,        # IMAGE_FILE_MACHINE_ARM
    0x01c2: ISA.UNKNOWN,      # IMAGE_FILE_MACHINE_THUMB
    0x01c4: ISA.ARM32,        # IMAGE_FILE_MACHINE_ARMNT
    0x01d3: ISA.UNKNOWN,      # IMAGE_FILE_MACHINE_AM33
    0x01f0: ISA.UNKNOWN,      # IMAGE_FILE_MACHINE_POWERPC
    0x01f1: ISA.UNKNOWN,      # IMAGE_FILE_MACHINE_POWERPCFP
    0x0200: ISA.UNKNOWN,      # IMAGE_FILE_MACHINE_IA64
    0x0266: ISA.MIPS32,       # IMAGE_FILE_MACHINE_MIPS16
    0x0268: ISA.MIPS32,       # IMAGE_FILE_MACHINE_MIPSFPU
    0x0269: ISA.MIPS64,       # IMAGE_FILE_MACHINE_MIPSFPU16
    0x0366: ISA.UNKNOWN,      # IMAGE_FILE_MACHINE_AXP64
    0x03a6: ISA.UNKNOWN,      # IMAGE_FILE_MACHINE_TRICORE
    0x03e0: ISA.UNKNOWN,      # IMAGE_FILE_MACHINE_CEF
    0x0466: ISA.UNKNOWN,      # IMAGE_FILE_MACHINE_EBC
    0x0500: ISA.RISCV32,      # IMAGE_FILE_MACHINE_RISCV32
    0x0501: ISA.RISCV64,      # IMAGE_FILE_MACHINE_RISCV64
    0x0502: ISA.RISCV64,      # IMAGE_FILE_MACHINE_RISCV128
    0x0520: ISA.LOONGARCH32,  # IMAGE_FILE_MACHINE_LOONGARCH32
    0x0521: ISA.LOONGARCH64,  # IMAGE_FILE_MACHINE_LOONGARCH64
    0x8664: ISA.X86_64,       # IMAGE_FILE_MACHINE_AMD64
    0xaa64: ISA.AARCH64,      # IMAGE_FILE_MACHINE_ARM64
    0x6232: ISA.LOONGARCH32,  # Alternative LoongArch32
    0x6264: ISA.LOONGARCH64,  # Alternative LoongArch64
}

# PE OptionalHeader Magic
PE_OPT_MAGIC_PE32 = 0x10b    # 32-bit
PE_OPT_MAGIC_PE32_PLUS = 0x20b  # 64-bit

# PE Subsystem values
PE_SUBSYSTEM_MAP: Dict[int, str] = {
    0: "unknown",
    1: "native",
    2: "windows_gui",
    3: "windows_cui",
    5: "os2_cui",
    7: "posix_cui",
    9: "windows_ce_gui",
    10: "efi_application",
    11: "efi_boot_service_driver",
    12: "efi_runtime_driver",
    13: "efi_rom",
    14: "xbox",
    16: "windows_boot_application",
}

# PE Characteristics
PE_CHARACTERISTICS_EXECUTABLE = 0x0002
PE_CHARACTERISTICS_DLL = 0x2000

# ============================================================================
# Mach-O Constants and Mapping Tables
# ============================================================================

# Mach-O CPU types
CPU_TYPE_X86 = 7
CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM = 12
CPU_TYPE_ARM64 = 0x0100000c
CPU_TYPE_POWERPC = 18
CPU_TYPE_MIPS = 0x1000004
CPU_TYPE_RISCV64 = 0x1000000 | 243  # CPU_TYPE_RISCV64
CPU_TYPE_LOONGARCH64 = 0x1000000 | 258

MACHO_CPUTYPE_MAP: Dict[Tuple[int, int], Tuple[ISA, int]] = {
    # (cputype, cpusubtype) -> (ISA, bits)
    (CPU_TYPE_X86, 3): (ISA.X86, 32),          # i386
    (CPU_TYPE_X86_64, 3): (ISA.X86_64, 64),    # x86_64
    (CPU_TYPE_ARM, 9): (ISA.ARM32, 32),        # ARMv7
    (CPU_TYPE_ARM, 11): (ISA.ARM32, 32),       # ARMv7f
    (CPU_TYPE_ARM64, 0): (ISA.AARCH64, 64),    # ARM64
    (CPU_TYPE_MIPS, 0): (ISA.MIPS32, 32),      # MIPS
    (CPU_TYPE_RISCV64, 0): (ISA.RISCV64, 64),  # RISC-V 64
    (CPU_TYPE_LOONGARCH64, 0): (ISA.LOONGARCH64, 64),  # LoongArch 64
}

# Mach-O file types
MACHO_FILETYPE_MAP: Dict[int, FileType] = {
    0x1: FileType.OBJECT,        # MH_OBJECT
    0x2: FileType.EXECUTABLE,    # MH_EXECUTE
    0x3: FileType.SHARED_LIB,    # MH_FVMLIB
    0x4: FileType.OBJECT,        # MH_CORE
    0x5: FileType.SHARED_LIB,    # MH_PRELOAD
    0x6: FileType.SHARED_LIB,    # MH_DYLIB
    0x7: FileType.EXECUTABLE,    # MH_DYLINKER
    0x8: FileType.OBJECT,        # MH_BUNDLE
    0x9: FileType.OBJECT,        # MH_DYLIB_STUB
    0xA: FileType.OBJECT,        # MH_DSYM
    0xB: FileType.SHARED_LIB,    # MH_KEXT_BUNDLE
}

# Mach-O Load Commands
LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_SYMSEG = 0x3
LC_THREAD = 0x4
LC_UNIXTHREAD = 0x5
LC_LOADFVMLIB = 0x6
LC_IDFVMLIB = 0x7
LC_IDENT = 0x8
LC_FVMFILE = 0x9
LC_PREPAGE = 0xA
LC_DYSYMTAB = 0xB
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_LOAD_DYLINKER = 0xE
LC_ID_DYLINKER = 0xF
LC_PREBOUND_DYLIB = 0x10
LC_ROUTINES = 0x11
LC_SUB_FRAMEWORK = 0x12
LC_SUB_UMBRELLA = 0x13
LC_SUB_CLIENT = 0x14
LC_SUB_LIBRARY = 0x15
LC_TWOLEVEL_HINTS = 0x16
LC_PREBIND_CKSUM = 0x17
LC_LOAD_WEAK_DYLIB = 0x18 | 0x80000000
LC_SEGMENT_64 = 0x19
LC_ROUTINES_64 = 0x1A
LC_UUID = 0x1B
LC_RPATH = 0x1C | 0x80000000
LC_CODE_SIGNATURE = 0x1D
LC_SEGMENT_SPLIT_INFO = 0x1E
LC_REEXPORT_DYLIB = 0x1F | 0x80000000
LC_LAZY_LOAD_DYLIB = 0x20
LC_ENCRYPTION_INFO = 0x21
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x22 | 0x80000000
LC_LOAD_UPWARD_DYLIB = 0x23 | 0x80000000
LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_IPHONEOS = 0x25
LC_FUNCTION_STARTS = 0x26
LC_DYLD_ENVIRONMENT = 0x27
LC_MAIN = 0x28 | 0x80000000
LC_DATA_IN_CODE = 0x29
LC_SOURCE_VERSION = 0x2A
LC_DYLIB_CODE_SIGN_DRS = 0x2B
LC_ENCRYPTION_INFO_64 = 0x2C
LC_LINKER_OPTION = 0x2D
LC_LINKER_OPTIMIZATION_HINT = 0x2E
LC_VERSION_MIN_TVOS = 0x2F
LC_VERSION_MIN_WATCHOS = 0x30
LC_NOTE = 0x31
LC_BUILD_VERSION = 0x32

# ============================================================================
# Data Classes for Parsed Information
# ============================================================================

@dataclass
class ElfInfo:
    """Parsed ELF header information."""
    isa: ISA = ISA.UNKNOWN
    bits: Optional[int] = None
    endian: Optional[Endian] = None
    abi: ABI = ABI.UNKNOWN
    filetype: FileType = FileType.UNKNOWN
    e_machine: int = 0
    ei_class: int = 0
    ei_data: int = 0
    ei_osabi: int = 0
    e_type: int = 0
    e_entry: int = 0
    phoff: int = 0
    shoff: int = 0
    phentsize: int = 0
    phnum: int = 0
    shentsize: int = 0
    shnum: int = 0
    shstrndx: int = 0
    interp: Optional[str] = None
    notes: List[Dict[str, Any]] = field(default_factory=list)
    dynlibs: List[str] = field(default_factory=list)
    sections: List[Dict[str, Any]] = field(default_factory=list)
    relocations: List[Dict[str, Any]] = field(default_factory=list)
    raw_fields: Dict[str, Any] = field(default_factory=dict)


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


@dataclass
class ArMember:
    """ar archive member information."""
    name: str
    offset: int
    size: int
    date: int = 0
    uid: int = 0
    gid: int = 0
    mode: int = 0
    format: FormatType = FormatType.UNKNOWN
    result: Optional[ProbeResult] = None


# ============================================================================
# Helper Functions
# ============================================================================

def read_u16(data: bytes, offset: int, endian: str = '<') -> int:
    return struct.unpack(f'{endian}H', data[offset:offset+2])[0]


def read_u32(data: bytes, offset: int, endian: str = '<') -> int:
    return struct.unpack(f'{endian}I', data[offset:offset+4])[0]


def read_u64(data: bytes, offset: int, endian: str = '<') -> int:
    return struct.unpack(f'{endian}Q', data[offset:offset+8])[0]


def read_i32(data: bytes, offset: int, endian: str = '<') -> int:
    return struct.unpack(f'{endian}i', data[offset:offset+4])[0]


def safe_read(data: bytes, offset: int, size: int) -> Optional[bytes]:
    """Safely read bytes, returning None if out of bounds."""
    if offset + size <= len(data):
        return data[offset:offset+size]
    return None


def determine_elf_abi(data: bytes, elf_info: ElfInfo) -> ABI:
    """Determine ELF ABI from multiple sources."""
    # Primary: EI_OSABI
    abi = ELF_OSABI_MAP.get(elf_info.ei_osabi, ABI.UNKNOWN)

    # Secondary: .note.ABI-tag
    for note in elf_info.notes:
        if note.get('name') == 'GNU' and note.get('type') == 1:  # NT_GNU_ABI_TAG
            desc = note.get('desc', b'')
            if len(desc) >= 12:
                os_name = struct.unpack('<I', desc[0:4])[0]
                if os_name == 0:  # Linux
                    abi = ABI.LINUX
                elif os_name == 3:  # FreeBSD
                    abi = ABI.FREEBSD
                # Could add more

    # Tertiary: DT_NEEDED paths
    for lib in elf_info.dynlibs:
        if '/system/lib' in lib or '/system/bin' in lib:
            abi = ABI.ANDROID
            break
        if '/usr/lib' in lib and 'linux' not in str(lib).lower():
            # Could be BSD
            pass

    return abi


# ============================================================================
# ELF Parser
# ============================================================================

def parse_elf(data: bytes, offset: int = 0) -> ElfInfo:
    """Parse ELF header and extract key information."""
    info = ElfInfo()

    if len(data) < offset + 64:
        info.raw_fields['error'] = 'truncated: less than 64 bytes'
        return info

    # ELF Identification (16 bytes)
    ei_class = data[offset + 4]
    ei_data = data[offset + 5]
    ei_version = data[offset + 6]
    ei_osabi = data[offset + 7]
    ei_abiversion = data[offset + 8]

    info.ei_class = ei_class
    info.ei_data = ei_data
    info.ei_osabi = ei_osabi
    info.raw_fields.update({
        'ei_class': ei_class,
        'ei_data': ei_data,
        'ei_version': ei_version,
        'ei_osabi': ei_osabi,
        'ei_abiversion': ei_abiversion,
    })

    # Determine endianness
    endian = '<' if ei_data == 1 else '>'
    info.endian = Endian.LITTLE if ei_data == 1 else Endian.BIG

    # Determine bits
    info.bits = 32 if ei_class == 1 else 64 if ei_class == 2 else None

    # ELF Header (varies by 32/64 bit)
    if info.bits == 32:
        # 32-bit ELF header (52 bytes after ident)
        e_type = read_u16(data, offset + 16, endian)
        e_machine = read_u16(data, offset + 18, endian)
        e_version = read_u32(data, offset + 20, endian)
        e_entry = read_u32(data, offset + 24, endian)
        e_phoff = read_u32(data, offset + 28, endian)
        e_shoff = read_u32(data, offset + 32, endian)
        e_flags = read_u32(data, offset + 36, endian)
        e_ehsize = read_u16(data, offset + 40, endian)
        e_phentsize = read_u16(data, offset + 42, endian)
        e_phnum = read_u16(data, offset + 44, endian)
        e_shentsize = read_u16(data, offset + 46, endian)
        e_shnum = read_u16(data, offset + 48, endian)
        e_shstrndx = read_u16(data, offset + 50, endian)
    else:
        # 64-bit ELF header (64 bytes after ident)
        e_type = read_u16(data, offset + 16, endian)
        e_machine = read_u16(data, offset + 18, endian)
        e_version = read_u32(data, offset + 20, endian)
        e_entry = read_u64(data, offset + 24, endian)
        e_phoff = read_u64(data, offset + 32, endian)
        e_shoff = read_u64(data, offset + 40, endian)
        e_flags = read_u32(data, offset + 48, endian)
        e_ehsize = read_u16(data, offset + 52, endian)
        e_phentsize = read_u16(data, offset + 54, endian)
        e_phnum = read_u16(data, offset + 56, endian)
        e_shentsize = read_u16(data, offset + 58, endian)
        e_shnum = read_u16(data, offset + 60, endian)
        e_shstrndx = read_u16(data, offset + 62, endian)

    info.e_type = e_type
    info.e_machine = e_machine
    info.e_entry = e_entry
    info.phoff = e_phoff
    info.shoff = e_shoff
    info.phentsize = e_phentsize
    info.phnum = e_phnum
    info.shentsize = e_shentsize
    info.shnum = e_shnum
    info.shstrndx = e_shstrndx

    info.raw_fields.update({
        'e_type': e_type,
        'e_machine': e_machine,
        'e_version': e_version,
        'e_entry': e_entry,
        'e_phoff': e_phoff,
        'e_shoff': e_shoff,
        'e_flags': e_flags,
        'e_ehsize': e_ehsize,
        'e_phentsize': e_phentsize,
        'e_phnum': e_phnum,
        'e_shentsize': e_shentsize,
        'e_shnum': e_shnum,
        'e_shstrndx': e_shstrndx,
    })

    # Map ISA
    info.isa = ELF_MACHINE_MAP.get(e_machine, ISA.UNKNOWN)

    # Map file type
    info.filetype = ELF_TYPE_MAP.get(e_type, FileType.UNKNOWN)

    # Determine ABI
    info.abi = determine_elf_abi(data, info)

    # Parse program headers for interpreter
    if e_phoff > 0 and e_phnum > 0 and e_phoff + e_phnum * e_phentsize <= len(data):
        parse_elf_program_headers(data, offset, info, endian)

    # Parse section headers
    if e_shoff > 0 and e_shnum > 0 and e_shoff + e_shnum * e_shentsize <= len(data):
        parse_elf_section_headers(data, offset, info, endian)

    return info


def parse_elf_program_headers(data: bytes, base_offset: int, info: ElfInfo, endian: str):
    """Parse ELF program headers for PT_INTERP and PT_DYNAMIC."""
    phoff = info.phoff
    phentsize = info.phentsize
    phnum = info.phnum

    for i in range(phnum):
        ph_offset = base_offset + phoff + i * phentsize
        if ph_offset + phentsize > len(data):
            break

        if info.bits == 32:
            p_type = read_u32(data, ph_offset, endian)
            p_offset = read_u32(data, ph_offset + 4, endian)
            p_vaddr = read_u32(data, ph_offset + 8, endian)
            p_paddr = read_u32(data, ph_offset + 12, endian)
            p_filesz = read_u32(data, ph_offset + 16, endian)
            p_memsz = read_u32(data, ph_offset + 20, endian)
            p_flags = read_u32(data, ph_offset + 24, endian)
            p_align = read_u32(data, ph_offset + 28, endian)
        else:
            p_type = read_u32(data, ph_offset, endian)
            p_flags = read_u32(data, ph_offset + 4, endian)
            p_offset = read_u64(data, ph_offset + 8, endian)
            p_vaddr = read_u64(data, ph_offset + 16, endian)
            p_paddr = read_u64(data, ph_offset + 24, endian)
            p_filesz = read_u64(data, ph_offset + 32, endian)
            p_memsz = read_u64(data, ph_offset + 40, endian)
            p_align = read_u64(data, ph_offset + 48, endian)

        if p_type == 3:  # PT_INTERP
            interp_offset = base_offset + p_offset
            if interp_offset + p_filesz <= len(data):
                interp_bytes = data[interp_offset:interp_offset + p_filesz]
                info.interp = interp_bytes.rstrip(b'\0').decode('ascii', errors='ignore')
        elif p_type == 2:  # PT_DYNAMIC
            parse_elf_dynamic(data, base_offset + p_offset, info, endian)
        elif p_type == 4:  # PT_NOTE
            parse_elf_notes(data, base_offset + p_offset, p_filesz, info, endian)


def parse_elf_dynamic(data: bytes, offset: int, info: ElfInfo, endian: str):
    """Parse ELF dynamic section for DT_NEEDED."""
    if info.bits == 32:
        entry_size = 8
        tag_off, val_off = 0, 4
        read_tag = lambda o: read_u32(data, o, endian)
        read_val = lambda o: read_u32(data, o, endian)
    else:
        entry_size = 16
        tag_off, val_off = 0, 8
        read_tag = lambda o: read_u64(data, o, endian)
        read_val = lambda o: read_u64(data, o, endian)

    i = 0
    while True:
        entry_offset = offset + i * entry_size
        if entry_offset + entry_size > len(data):
            break

        tag = read_tag(entry_offset + tag_off)
        val = read_val(entry_offset + val_off)

        if tag == 0:  # DT_NULL
            break
        elif tag == 1:  # DT_NEEDED
            # String table offset needed - simplified
            pass
        elif tag == 5:  # DT_STRTAB
            strtab_offset = val
        elif tag == 6:  # DT_SYMTAB
            pass

        i += 1
        if i > 1000:  # Safety limit
            break


def parse_elf_notes(data: bytes, offset: int, size: int, info: ElfInfo, endian: str):
    """Parse ELF note sections."""
    end = offset + size
    while offset + 12 <= end:
        namesz = read_u32(data, offset, endian)
        descsz = read_u32(data, offset + 4, endian)
        ntype = read_u32(data, offset + 8, endian)

        name_offset = offset + 12
        if name_offset + namesz > len(data):
            break
        name = data[name_offset:name_offset + namesz].rstrip(b'\0')

        desc_offset = name_offset + ((namesz + 3) & ~3)
        if desc_offset + descsz > len(data):
            break
        desc = data[desc_offset:desc_offset + descsz]

        info.notes.append({
            'name': name.decode('ascii', errors='ignore'),
            'type': ntype,
            'desc': desc,
        })

        next_offset = desc_offset + ((descsz + 3) & ~3)
        if next_offset <= offset:
            break
        offset = next_offset


def parse_elf_section_headers(data: bytes, base_offset: int, info: ElfInfo, endian: str):
    """Parse ELF section headers for section names and relocations."""
    shoff = info.shoff
    shentsize = info.shentsize
    shnum = info.shnum
    shstrndx = info.shstrndx

    # First, read section header string table
    strtab_data = b''
    if shstrndx < shnum:
        strtab_hdr_offset = base_offset + shoff + shstrndx * shentsize
        if info.bits == 32:
            strtab_offset = read_u32(data, strtab_hdr_offset + 16, endian)
            strtab_size = read_u32(data, strtab_hdr_offset + 20, endian)
        else:
            strtab_offset = read_u64(data, strtab_hdr_offset + 24, endian)
            strtab_size = read_u64(data, strtab_hdr_offset + 32, endian)

        strtab_abs = base_offset + strtab_offset
        if strtab_abs + strtab_size <= len(data):
            strtab_data = data[strtab_abs:strtab_abs + strtab_size]

    def get_section_name(name_idx: int) -> str:
        if name_idx < len(strtab_data):
            end = strtab_data.find(b'\0', name_idx)
            if end > name_idx:
                return strtab_data[name_idx:end].decode('ascii', errors='ignore')
        return ''

    for i in range(shnum):
        sh_offset = base_offset + shoff + i * shentsize
        if sh_offset + shentsize > len(data):
            break

        if info.bits == 32:
            sh_name = read_u32(data, sh_offset, endian)
            sh_type = read_u32(data, sh_offset + 4, endian)
            sh_flags = read_u32(data, sh_offset + 8, endian)
            sh_addr = read_u32(data, sh_offset + 12, endian)
            sh_offset_val = read_u32(data, sh_offset + 16, endian)
            sh_size = read_u32(data, sh_offset + 20, endian)
            sh_link = read_u32(data, sh_offset + 24, endian)
            sh_info = read_u32(data, sh_offset + 28, endian)
            sh_addralign = read_u32(data, sh_offset + 32, endian)
            sh_entsize = read_u32(data, sh_offset + 36, endian)
        else:
            sh_name = read_u32(data, sh_offset, endian)
            sh_type = read_u32(data, sh_offset + 4, endian)
            sh_flags = read_u64(data, sh_offset + 8, endian)
            sh_addr = read_u64(data, sh_offset + 16, endian)
            sh_offset_val = read_u64(data, sh_offset + 24, endian)
            sh_size = read_u64(data, sh_offset + 32, endian)
            sh_link = read_u32(data, sh_offset + 40, endian)
            sh_info = read_u32(data, sh_offset + 44, endian)
            sh_addralign = read_u64(data, sh_offset + 48, endian)
            sh_entsize = read_u64(data, sh_offset + 56, endian)

        name = get_section_name(sh_name)

        sec_info = {
            'index': i,
            'name': name,
            'type': sh_type,
            'flags': sh_flags,
            'addr': sh_addr,
            'offset': sh_offset_val,
            'size': sh_size,
            'link': sh_link,
            'info': sh_info,
            'addralign': sh_addralign,
            'entsize': sh_entsize,
        }
        info.sections.append(sec_info)

        # Check for relocation sections
        if sh_type in (ELF_SHT_REL, ELF_SHT_RELA):
            parse_elf_relocations(data, base_offset + sh_offset_val, sh_size, sh_entsize, info, endian)


def parse_elf_relocations(data: bytes, offset: int, size: int, entsize: int, info: ElfInfo, endian: str):
    """Parse ELF relocation entries."""
    if entsize not in (8, 16, 24):
        return

    count = size // entsize
    for i in range(min(count, 100)):  # Limit for performance
        rel_offset = offset + i * entsize
        if rel_offset + entsize > len(data):
            break

        if info.bits == 32:
            r_offset = read_u32(data, rel_offset, endian)
            r_info = read_u32(data, rel_offset + 4, endian)
            r_type = r_info & 0xff
            r_sym = r_info >> 8
            if entsize == 16:  # RELA
                r_addend = read_i32(data, rel_offset + 8, endian)
            else:
                r_addend = 0
        else:
            r_offset = read_u64(data, rel_offset, endian)
            r_info = read_u64(data, rel_offset + 8, endian)
            r_type = r_info & 0xffffffff
            r_sym = r_info >> 32
            if entsize == 24:  # RELA
                r_addend = read_i32(data, rel_offset + 16, endian)  # Actually i64
            else:
                r_addend = 0

        info.relocations.append({
            'offset': r_offset,
            'type': r_type,
            'sym': r_sym,
            'addend': r_addend,
        })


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


def read_i16(data: bytes, offset: int, endian: str = '<') -> int:
    return struct.unpack(f'{endian}h', data[offset:offset+2])[0]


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


# ============================================================================
# ar Archive Parser
# ============================================================================

def parse_ar(data: bytes, offset: int = 0) -> List[ArMember]:
    """Parse ar archive and return member list."""
    from machmark.probe import parse_ar_name, parse_ar_size

    members = []
    if len(data) < offset + 8 or data[offset:offset+8] != b'!<arch>\n':
        return members

    # Look for string table
    string_table = b''
    current_offset = offset + 8
    while current_offset + 60 <= len(data):
        hdr = data[current_offset:current_offset+60]
        if hdr[58:60] != b'\n':
            break
        name = parse_ar_name(hdr, data, current_offset)
        size = parse_ar_size(hdr)
        if name == '//':
            string_table = data[current_offset+60:current_offset+60+size]
            break
        current_offset += 60 + ((size + 1) & ~1)

    # Parse members
    current_offset = offset + 8
    while current_offset + 60 <= len(data):
        hdr = data[current_offset:current_offset+60]
        if hdr[58:60] != b'\n':
            break

        name = parse_ar_name(hdr, data, current_offset)
        date = int(hdr[16:28].decode('ascii', errors='ignore').strip() or 0)
        uid = int(hdr[28:34].decode('ascii', errors='ignore').strip() or 0)
        gid = int(hdr[34:40].decode('ascii', errors='ignore').strip() or 0)
        mode = int(hdr[40:48].decode('ascii', errors='ignore').strip() or 0, 8)
        size = parse_ar_size(hdr)

        # Skip special members
        if name in ('/', '/SYM64/', '//', '__.SYMDEF', '__.SYMDEF SORTED'):
            current_offset += 60 + ((size + 1) & ~1)
            continue

        # Resolve name from string table
        if name.startswith('/') and name[1:].isdigit() and string_table:
            try:
                str_offset = int(name[1:])
                end = string_table.find(b'/', str_offset)
                if end > str_offset:
                    name = string_table[str_offset:end].decode('ascii', errors='ignore')
            except (ValueError, IndexError):
                pass

        member = ArMember(
            name=name,
            offset=current_offset + 60,
            size=size,
            date=date,
            uid=uid,
            gid=gid,
            mode=mode,
        )
        members.append(member)
        current_offset += 60 + ((size + 1) & ~1)

    return members


# ============================================================================
# Unified Parser Dispatcher
# ============================================================================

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
        from machmark.probe import detect_format, ProbeResult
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


# Convenience function for direct parsing
def identify_format(data: bytes) -> Tuple[FormatType, Any]:
    """Identify format and parse header in one call."""
    from machmark.probe import probe
    probe_result = probe(data)
    header_info = parse_header(data, probe_result)
    return probe_result.format, header_info