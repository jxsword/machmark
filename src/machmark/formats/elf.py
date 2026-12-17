"""ELF header parser."""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any

from machmark.types import (
    ISA, ABI, Endian, FileType,
    ELF_MACHINE_MAP, ELF_OSABI_MAP, ELF_TYPE_MAP,
    ELF_SHT_REL, ELF_SHT_RELA,
)
from machmark._bytes import read_u16, read_u32, read_u64, read_i32, read_i16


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



def determine_elf_abi(data: bytes, elf_info: ElfInfo) -> ABI:
    """Determine ELF ABI from multiple sources."""
    # Primary: EI_OSABI
    abi = ELF_OSABI_MAP.get(elf_info.ei_osabi, ABI.UNKNOWN)

    # Secondary: .note.ABI-tag
    for note in elf_info.notes:
        if note.get('name') == 'GNU' and note.get('type') == 1:  # NT_GNU_ABI_TAG
            desc = note.get('desc', b'')
            if len(desc) >= 4:
                os_name = read_u32(desc, 0, '<')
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
