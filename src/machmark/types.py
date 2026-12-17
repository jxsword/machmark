"""Shared enums and mapping tables for Machmark."""

from __future__ import annotations
from enum import Enum
from typing import Dict, List, Optional, Tuple


class FormatType(Enum):
    """Supported binary formats."""
    ELF = "ELF"
    PE = "PE"
    MACHO = "Mach-O"
    MACHO_FAT = "MACHO_FAT"
    COFF_OBJ = "COFF_OBJ"
    AR = "AR"
    UNKNOWN = "UNKNOWN"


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
