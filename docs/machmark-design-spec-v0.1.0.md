# Machmark: 静态二进制架构与格式识别设计规范

**版本**：v0.1.0（已实现）  
**日期**：2026-12-18  
**实现状态**：核心识别逻辑已落地并通过 8 平台回归测试（47 passed / 1 skipped），工程目录结构详见 [ARCHITECTURE.md](../ARCHITECTURE.md)  
**相关文件**：`raw/sysprobe-v0.1.0-results.txt`（地面真值）

---

## 1. 整体架构设计

### 1.1 四层流水线
```
魔数分派 → 格式解析 → 证据采集 → 置信度投票
```

### 1.2 模块划分（实际实现）

| 模块 | 层 | 职责 |
|------|----|------|
| `probe.py` | 第一层 | 魔数识别、格式分派、Fat Binary/ar 归档递归展开 |
| `header.py` | 第二层门面 | `parse_header()` 分派器（117 行），re-export `formats.*` 解析器与 `types` 类型 |
| `formats/elf.py` | 第二层实现 | ELF 头部解析（ElfInfo）、program/section headers、notes、动态段、重定位 |
| `formats/pe.py` | 第二层实现 | PE/COFF 头部解析（PeInfo）、数据目录、导入/导出表、节区 |
| `formats/macho.py` | 第二层实现 | Mach-O 头部解析（MachoInfo）、load commands、segments、符号表 |
| `formats/coff.py` | 第二层实现 | COFF 目标文件解析（CoffInfo）、节区、重定位、符号表 |
| `evidence.py` | 第三层 | 6 类证据采集（header_field/section_pattern/instruction_pattern/relocation_type/dynamic_link/heuristic）、加权投票 |
| `identify.py` | 第四层 | 统一入口 `identify(data)`，显式多架构 header 匹配（`parsed_by_format` + `candidates.pop`） |
| `cli.py` | 接口 | CLI 命令行：`id`/`identify`/`batch`/`probe`/`header`/`evidence`/`version` |
| `_bytes.py` | 基础设施 | 统一字节读取工具（probe/header/evidence 共用） |
| `types.py` | 基础设施 | ISA/ABI/Endian/FileType 枚举 + 所有映射表（FormatType 集中于此） |
| `testing/corpus.py` | 测试 | 语料加载、地面真值解析、样本匹配（仅测试使用，不导出公共 API） |

**说明**：设计初期按 4 个产品模块（`machmark-probe` 等连字符命名）规划；落地时按 Python 包规范拆分为 13 个文件，职责边界不变，仅工程组织更细。header.py 从原 1716 行巨型文件拆为门面 + 4 个格式解析器。

### 1.3 数据流向
```
输入字节流
    ↓
[魔数识别] → 格式分派 (ELF/PE/Mach-O/COFF_OBJ/AR/UNKNOWN)
    ↓
[格式解析器] → 头部字段 + 结构体遍历
    ↓
[证据采集器] → header_field / section_pattern / instruction_pattern / relocation_type / dynamic_link / heuristic
    ↓
[置信度投票] → 加权求和归一化
    ↓
输出 JSON (单架构 / 多架构列表)
```

---

## 2. 关键判别特征对照表（含优先级）

| 格式 | 优先级 | 魔数/签名 | 架构字段（枚举值示例） | 位宽判别 | OS/ABI 判别 | 备选证据（降序权重） |
|-----|--------|-----------|------------------------|----------|-------------|----------------------|
| **ELF** | P0 | `0x7F 'E' 'L' 'F'` (4B) | `e_machine`: EM_386(3), EM_X86_64(62), EM_ARM(40), EM_AARCH64(183), EM_RISCV(243), EM_MIPS(8), EM_LOONGARCH(258) | `EI_CLASS`: 1=32位, 2=64位 | `EI_OSABI`: 0=SysV/Linux, 3=Linux, 6=FreeBSD, 97=ARM, 255=Linux | 1. `.interp`/PT_INTERP 路径 2. `.note.gnu.build-id`/`.note.ABI-tag` 3. 动态段 `DT_NEEDED` 库名模式 4. Section Header `sh_flags`/`sh_type` 模式 5. 重定位表类型 (REL/RELA) 6. 入口点指令模式采样 |
| **PE/COFF** | P0 | `MZ` (DOS stub) + `PE\0\0` (PE 签名, 偏移 0x3C) | `COFF Header.Machine`: IMAGE_FILE_MACHINE_I386(0x14c), AMD64(0x8664), ARM(0x1c0), ARM64(0xaa64), RISCV32(0x5032), RISCV64(0x5064), LOONGARCH32(0x6232), LOONGARCH64(0x6264) | `OptionalHeader.Magic`: 0x10b=PE32(32位), 0x20b=PE32+(64位) | `Subsystem`: 2=GUI, 3=CUI, 9=Windows CE, 10=EFI; `DllCharacteristics`; 导入表 DLL 名模式 (KERNEL32.dll 等) | 1. 导入表 (IAT) DLL/函数名 2. `.pdata`/.xdata 异常处理表 3. 资源段结构 4. 丰富头 5. 证书表/签名 6. 入口点指令模式 |
| **Mach-O** | P0 | `0xFEEDFACE` (32位) / `0xFEEDFACF` (64位) / `0xCAFEBABE` (Fat/Universal) | `cputype` + `cpusubtype`: CPU_TYPE_X86(7)+X86_64_ALL(3), CPU_TYPE_ARM(12)+V7/V7F, CPU_TYPE_ARM64(16777228), CPU_TYPE_RISCV64(0x1000000+243) | 魔数隐含: MH_MAGIC=32位, MH_MAGIC_64=64位 | 隐含于 cputype (Apple 平台); `LC_VERSION_MIN_MACOSX`/`IPHONEOS`/`TVOS`/`WATCHOS` 明确版本 | 1. Load Commands: `LC_LOAD_DYLIB`/`LC_LOAD_WEAK_DYLIB` 路径 2. `LC_SYMTAB`/`LC_DYSYMTAB` 符号表 3. `LC_SEGMENT`/`LC_SEGMENT_64` 段名 (`__TEXT`, `__DATA`) 4. `LC_CODE_SIGNATURE` 签名 5. 入口点指令模式 (`LC_MAIN`/`LC_UNIXTHREAD`) |
| **ar (静态库)** | P1 | `!<arch>\n` (8B) | 递归解析成员文件 (每个成员有独立魔数) | 递归解析成员文件 | 递归解析成员文件 | 1. 成员文件名模式 (`*.o`, `*.obj`, `__.SYMDEF`) 2. 成员头部 `ar_hdr` 识别格式 3. BSD/GNU/COFF 变体差异处理 |
| **COFF 目标文件** | P1 | 无 DOS stub，直接 `COFF Header` (Machine + NumberOfSections + ...) | 同 PE `Machine` 字段 | 无 OptionalHeader → 默认 32 位 (或通过 Section Alignment 推断) | 无 Subsystem → 推断为通用 COFF | 1. Section 名 (`.text`, `.data`, `.bss`, `.debug$*`) 2. 重定位表 3. 符号表字符串表 4. 调试信息 (CodeView/PDB 指针) |

**优先级说明**：P0 = 主流可执行/共享库格式，优先解析；P1 = 目标文件/归档，作为容器二次展开处理。

---

## 3. 逻辑流程图

### 3.1 主流程
```mermaid
flowchart TD
    A[/输入: 字节流/] --> B{魔数识别}
    B -- 0x7F ELF --> C[ELF 解析器]
    B -- MZ + PE\0\0 --> D[PE/COFF 解析器]
    B -- FEEDFACE/FEEDFACF --> E[Mach-O 解析器]
    B -- CAFEBABE --> F[Fat Binary 解析器]
    B -- !<arch>\n --> G[ar 归档解析器]
    B -- 其它 --> H[未知格式]
    C --> I[证据采集器]
    D --> I
    E --> I
    F --> I
    G --> I
    I --> J{置信度投票}
    J -- 高置信度 --> K[输出单架构结果]
    J -- 多架构 --> L[输出架构列表]
    J -- 低置信度 --> M[输出 unknown + warnings]
    K --> N[/JSON 结果/]
    L --> N
    M --> N
    H --> N
    classDef primary fill:#e3f2fd,stroke:#1976d2;
    classDef secondary fill:#f3e5f5,stroke:#7b1fa2;
    classDef warning fill:#fff3e0,stroke:#f57c00;
    classDef error fill:#ffebee,stroke:#c62828;
    class A,N primary;
    class B,C,D,E,F,G,I,J secondary;
    class H,M warning;
```

### 3.2 ELF 解析子流程
```mermaid
flowchart TD
    A[ELF 头部] --> B{EI_CLASS}
    B -- 1 --> C[32位布局]
    B -- 2 --> D[64位布局]
    C --> E[解析 e_machine]
    D --> E
    E --> F[映射表查 ISA]
    F --> G[解析 EI_DATA 字节序]
    G --> H[解析 EI_OSABI]
    H --> I[遍历 Program Header]
    I --> J{PT_INTERP 存在?}
    J -- 是 --> K[提取解释器路径]
    J -- 否 --> L[遍历 Section Header]
    K --> M[解析 .note 段]
    L --> M
    M --> N[指令采样 @ entry]
    N --> O[重定位表一致性检查]
    O --> P[输出 ElfInfo]
```

### 3.3 PE/COFF 解析子流程
```mermaid
flowchart TD
    A[DOS Header] --> B[读取 e_lfanew]
    B --> C{PE 签名存在?}
    C -- 否 --> D[COFF 目标文件路径]
    C -- 是 --> E[解析 COFF Header]
    E --> F[Machine -> ISA]
    F --> G[OptionalHeader Magic]
    G --> H{0x10b/0x20b?}
    H -- 0x10b --> I[PE32 32位]
    H -- 0x20b --> J[PE32+ 64位]
    I --> K[解析 Subsystem/DLLChars]
    J --> K
    K --> L[解析数据目录表]
    L --> M[导入表解析]
    M --> N[节区表解析]
    N --> O[指令采样 @ EntryPoint]
    O --> P[输出 PeInfo]
    D --> Q[解析 COFF Header Only]
    Q --> R[Section/Reloc/Symbol 表]
    R --> P
```

### 3.4 异常处理分支 (加壳/截断/Fat/导入库)
```mermaid
flowchart TD
    A[格式解析完成] --> B{熵值 > 7.5?}
    B -- 是 --> C[标记 packed]
    B -- 否 --> D{文件截断?}
    C --> E[降低置信度 ×0.5]
    D -- 是 --> F[partial=true]
    D -- 否 --> G{Fat Binary?}
    F --> H[仅输出已解析字段]
    G -- 是 --> I[递归解析各 slice]
    G -- 否 --> J{导入库?}
    I --> K[合并架构列表]
    J -- 是 --> L[filetype=import-lib]
    J -- 否 --> M[正常输出]
    E --> M
    H --> M
    K --> M
    L --> M
```

---

## 4. 核心算法伪代码/详细描述

### 4.1 魔数识别与格式分派器
```python
def detect_format(data: bytes, offset: int = 0, scan_depth: int = 256) -> FormatType:
    # 精确匹配当前偏移魔数
    fmt = _detect_format_at_offset(data, offset)
    if fmt is not None:
        return fmt
    # 向前扫描魔数（处理 ar 成员内嵌文件名等场景）
    for i in range(1, scan_depth):
        fmt = _detect_format_at_offset(data, offset + i)
        if fmt is not None:
            return fmt
    return FormatType.UNKNOWN

def _detect_format_at_offset(data: bytes, offset: int) -> FormatType | None:
    if data[offset:offset+4] == b'\x7fELF': return FormatType.ELF
    if data[offset:offset+2] == b'MZ' and len(data) > offset + 0x3c:
        pe_off = read_u32(data, offset + 0x3c)
        if pe_off < len(data) - offset and data[offset+pe_off:offset+pe_off+4] == b'PE\0\0':
            return FormatType.PE
        # 无 PE 签名但有 COFF Header → COFF 目标文件
        # 增强判别：known_machines 集合 + opt_header_size == 0 + 节区数合理性
        if pe_off >= len(data) - offset or data[offset+pe_off:offset+pe_off+2] != b'PE':
            machine = read_u16(data, offset + pe_off + 4)
            if machine in KNOWN_MACHINES and n_sections <= 96:
                return FormatType.COFF_OBJ
    if data[offset:offset+4] in (b'\xfe\xed\xfa\xce', b'\xfe\xed\xfa\xcf'):
        return FormatType.MACHO
    if data[offset:offset+4] == b'\xca\xfe\xba\xbe':  # Fat/Universal
        return FormatType.MACHO_FAT   # Fat 与普通 Mach-O 分离
    if data[offset:offset+8] == b'!<arch>\n':
        return FormatType.AR
    return None
```

### 4.2 ELF 头部解析
```python
def parse_elf(data: bytes) -> ElfInfo:
    if len(data) < 64:  # 截断防御
        return ElfInfo(error='truncated: file too small')
    ei_class = data[4]      # 1=32位, 2=64位
    ei_data  = data[5]      # 1=LE, 2=BE
    ei_osabi = data[7]      # OSABI
    # 按 EI_CLASS 分支两种头部布局（32/64 位字段偏移不同）
    if ei_class == 1:
        e_machine = read_u16(data, 18, endian=ei_data)   # 32位布局
        e_type    = read_u16(data, 16, endian=ei_data)
        e_entry   = read_u32(data, 24, endian=ei_data)
        ...
    else:
        e_machine = read_u16(data, 18, endian=ei_data)   # 64位布局
        e_type    = read_u16(data, 16, endian=ei_data)
        e_entry   = read_u64(data, 24, endian=ei_data)
        ...
    # 映射表
    isa = ELF_MACHINE_MAP.get(e_machine, ISA.UNKNOWN)
    bits = 32 if ei_class == 1 else 64
    abi  = ELF_OSABI_MAP.get(ei_osabi, ABI.UNKNOWN)
    # 备选证据：遍历 Program Header / Section Header
    interp = find_interp(data, ei_class, ei_data)
    notes  = parse_notes(data, ei_class, ei_data)
    dynlibs = parse_dynamic(data, ei_class, ei_data)
    # 指令模式采样：在 entry point 附近解码 64 字节
    insn_evidence = sample_instructions(data, e_entry, bits, isa)
    return ElfInfo(isa, bits, abi, e_type, interp, notes, dynlibs, insn_evidence)
```

### 4.3 PE/COFF 头部解析
```python
def parse_pe(data: bytes) -> PeInfo:
    pe_off = read_u32(data, 0x3c)
    coff = data[pe_off+4:pe_off+24]
    machine = read_u16(data, pe_off + 4)
    n_sections = read_u16(data, pe_off + 6)
    opt_magic = read_u16(data, pe_off + 24)  # 0x10b/0x20b
    # OptionalHeader 解析（偏移相对 Optional Header 起点，PE32/PE32+ 分别计算）
    opt_offset = pe_off + 24
    if opt_magic == 0x10b:      # PE32
        subsystem = read_u16(data, opt_offset + 68)
        dll_chars = read_u16(data, opt_offset + 70)
        entry_rva = read_u32(data, opt_offset + 28)
        bits = 32
    else:                       # PE32+
        subsystem = read_u16(data, opt_offset + 68)
        dll_chars = read_u16(data, opt_offset + 70)
        entry_rva = read_u64(data, opt_offset + 28)
        bits = 64
    # 导入表解析
    imports = parse_import_table(data, pe_off, opt_magic)
    # 节区表解析
    sections = parse_sections(data, pe_off, n_sections)
    # 指令模式采样
    insn_evidence = sample_instructions_at_rva(data, entry_rva, sections, bits)
    return PeInfo(isa=PE_MACHINE_MAP[machine], bits=bits,
                  subsystem=subsystem, dll_chars=dll_chars, imports=imports, ...)
```

### 4.4 Mach-O 头部解析
```python
def parse_macho(data: bytes) -> MachoInfo:
    # 实际处理 6 种魔数变体（双向字节序），并非"总是大端"
    magic = read_u32(data, 0)
    if magic in (0xfeedface, 0xfeedfacf):      # 大端 MH_MAGIC / MH_MAGIC_64
        endian = 'big'
    elif magic in (0xcefaedfe, 0xcffaedfe):    # 小端 MH_CIGAM / MH_CIGAM_64
        endian = 'little'
    elif magic == 0xcafebabe:                  # Fat/Universal
        return parse_fat_binary(data)
    else:
        return MachoInfo(error='unknown macho magic')
    hdr = MachHeader.parse(data, endian=endian)
    cputype = hdr.cputype
    cpusubtype = hdr.cpusubtype
    filetype = hdr.filetype
    # cputype 未命中映射表时回退猜测（cputype 单独查表）
    isa = MACHO_CPUTYPE_MAP.get((cputype, cpusubtype))
    if isa is None:
        isa = MACHO_CPUTYPE_MAP.get(cputype, ISA.UNKNOWN)
    # Load Commands 遍历
    cmds = parse_load_commands(data, hdr.sizeofcmds, endian)
    dylibs = [c for c in cmds if c.cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB)]
    version_min = next((c for c in cmds if c.cmd in LC_VERSION_MIN_*), None)
    entry_cmd = next((c for c in cmds if c.cmd in (LC_MAIN, LC_UNIXTHREAD)), None)
    insn_evidence = sample_instructions_at_entry(data, entry_cmd)
    return MachoInfo(isa=isa,
                     bits=64 if magic in (0xfeedfacf, 0xcffaedfe) else 32,
                     filetype=filetype, dylibs=dylibs, version_min=version_min, ...)
```

### 4.5 ar 归档递归展开器
```python
def parse_ar(data: bytes, depth: int = 0, max_depth: int = 10,
             visited: set | None = None) -> ProbeResult:
    if depth > max_depth:
        return ProbeResult(warnings=['ar: max recursion depth exceeded'])
    if visited is None:
        visited = set()
    members = []
    offset = 8  # 跳过 !<arch>\n
    while offset < len(data):
        hdr = data[offset:offset+60]
        # 两遍扫描：GNU '//' 字符串表 + BSD '#1/' 长文件名
        name = parse_ar_name(hdr, data, offset)
        size = parse_ar_size(hdr)
        # 循环检测：记录已访问 (file_offset, size) 元组
        key = (offset, size)
        if key in visited:
            break
        visited.add(key)
        member_data = data[offset+60:offset+60+size]
        # 递归识别成员格式
        member_result = identify(member_data)
        members.append(MemberResult(name, member_result))
        offset += 60 + align(size, 2)
    return ProbeResult(members=members, warnings=['ar-archive'])
```

### 4.6 证据加权投票算法
```python
EVIDENCE_WEIGHTS = {
    'header_field': 0.55,   # e_machine, Machine, cputype 等决定性字段
    'section_pattern': 0.15,  # 节区名/标志/类型模式
    'instruction_pattern': 0.15,  # 入口点/代码段指令解码匹配
    'relocation_type': 0.05,   # 重定位类型与 ISA 一致性
    'dynamic_link': 0.05,      # .interp/导入表/LC_LOAD_DYLIB 路径特征
    'heuristic': 0.05,         # 熵值、字符串、文件大小等启发式
}

# 最小化二进制专用权重表（设计第 5 节"最小化二进制"行）
MINIMAL_EVIDENCE_WEIGHTS = {
    'header_field': 0.70,
    'section_pattern': 0.10,
    'instruction_pattern': 0.10,
    'relocation_type': 0.05,
    'dynamic_link': 0.03,
    'heuristic': 0.02,
}

def compute_confidence(evidence_list: List[Evidence],
                       weights: dict = EVIDENCE_WEIGHTS,
                       is_packed: bool = False) -> float:
    # 同类证据去重取最高权重
    by_type = {}
    for e in evidence_list:
        if e.type not in by_type or e.weight > by_type[e.type].weight:
            by_type[e.type] = e
    # 加权求和，归一化到 [0,1]
    total = sum(weights[t] for t in by_type)
    matched = sum(weights[t] * by_type[t].weight for t in by_type)
    confidence = matched / total if total > 0 else 0.0
    # 加壳惩罚：直接参数化（设计流程图 3.4 的 ×0.5）
    if is_packed:
        confidence *= 0.5
    return confidence
```

> **实现状态**：`MINIMAL_EVIDENCE_WEIGHTS` 表已在 `evidence.py` 定义，`compute_confidence` 支持 `weights` 参数传入，但 `identify.py` 调用时**未传 MINIMAL 表**——即 MINIMAL 权重目前为"已定义未接线"状态，待后续接入 `is_minimal` 判定。

### 4.7 指令模式采样器
```python
# 实际实现：直接绑定 capstone（条件导入，未安装时静默降级为空证据）
try:
    from capstone import Cs, CS_ARCH_X86, CS_ARCH_ARM, CS_ARCH_ARM64, ...
    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False

def get_capstone_arch(isa: ISA, bits: int, endian: str):
    # ISA + bits + endian → capstone 常量映射
    # CS_ARCH_X86 / CS_ARCH_ARM / CS_ARCH_ARM64 / CS_ARCH_RISCV / CS_ARCH_MIPS
    # + CS_MODE_32 / CS_MODE_64 / CS_MODE_LITTLE_ENDIAN / CS_MODE_BIG_ENDIAN
    ...

def sample_instructions(data: bytes, offset: int, bits: int, isa: ISA) -> List[InsnEvidence]:
    if not HAS_CAPSTONE:
        return []  # capstone 未安装时降级
    arch, mode = get_capstone_arch(isa, bits, endian)
    md = Cs(arch, mode)
    insns = list(md.disasm(data[offset:offset+64], offset))
    # 匹配架构特征指令序列（8 ISA × 30+ 特征模式）
    matched_features = set()  # 同一特征只计一次证据
    for insn in insns:
        for pattern in INSTRUCTION_PATTERNS.get(isa, []):
            if pattern.matches(insn):
                matched_features.add(pattern.name)
    return [InsnEvidence(f, weight=0.8) for f in matched_features]
```

**实现说明**：
- 设计伪代码的 `DECODERS[isa]` 抽象层改为直接绑定 capstone（zydis 未采用）
- 特征覆盖从设计稿的 2 种 ISA（x86_64/aarch64）扩展到 8 种 ISA × 30+ 特征模式
- capstone 以条件导入方式集成，未安装时指令证据静默降级为空（不阻塞主流程）

### 4.8 Fat/Universal Binary 处理
- **Mach-O Fat**: 识别 `0xCAFEBABE`，解析 `fat_header` + `fat_arch` 数组，递归处理每个 slice
- **ELF 多架构**: 罕见，通过多个 PT_LOAD 段且 e_machine 不一致检测，或通过 `.note.gnu.property` 多架构标记
- **输出**: 返回架构列表 `archs: List[ArchResult]`，每个含独立置信度

### 4.9 重定位表一致性检查
```python
def check_relocations(data: bytes, fmt: FormatType, isa: ISA) -> Evidence:
    relocs = parse_relocations(data, fmt)
    expected_types = RELOC_TYPE_MAP[isa]  # e.g., R_X86_64_*, R_AARCH64_*, R_RISCV_*
    match_count = sum(1 for r in relocs if r.type in expected_types)
    if len(relocs) > 0:
        return Evidence('relocation_type', weight=match_count/len(relocs))
    return Evidence('relocation_type', weight=0.0)
```

---

## 5. 误判规避策略与边界条件处理

| 场景 | 风险 | 缓解策略 |
|------|------|----------|
| **Fat/Universal Binary** | 单一架构误判，只识别第一个 slice | 识别 `0xCAFEBABE` (Mach-O) 或 ELF 多 PT_LOAD 异构，递归解析每个 slice，输出架构列表 `archs[]`，每项含独立置信度 |
| **UPX/加壳/压缩** | 头部字段被修改/隐藏，节区名异常 (UPX0/UPX1)、导入表为空、EP 指向高熵节区 | 1. 节区熵值 > 7.5 标记 `packed` 2. 节区名匹配 `^UPX\|^aspack\|^themida` 3. 导入表极少/为空 4. EP 落在可写节区 → `warnings += ["packed"]`，置信度 × 0.5，依赖头部字段为主 |
| **最小化二进制** | 缺少 `.interp`、符号表、动态段、调试信息 | 头部字段权重提升至 0.7，节区/指令证据可缺失；输出 `evidence` 中标注 `minimal=true`。**实现现状**：`_is_minimal_binary` 判定已实现；`MINIMAL_EVIDENCE_WEIGHTS` 表已定义但 `identify` 调用未接线（见 4.6 节说明） |
| **交叉编译目标** | `EI_OSABI`/`Subsystem`/`LC_VERSION_MIN` 与运行环境不符 | 明确输出 `target_abi` 而非 `host_os`；不因环境不匹配降低置信度；`warnings += ["cross-compiled"]` |
| **截断/损坏文件** | 解析越界、字段不完整 | 所有读取前检查 `offset + size <= len(data)`；部分成功返回 `partial: true`，`confidence` 按已解析字段比例折算。**实现现状**：截断时在 `raw_fields['error']='truncated: ...'` 记录错误，`partial` 字段当前恒为 `false`（设计行为待实现） |
| **ar 归档嵌套/循环** | 无限递归、同一文件多次解析 | 递归深度 ≤ 10；记录已访问 `(file_offset, size)` 元组去重；成员名含 `__.SYMDEF` 跳过 |
| **COFF 目标文件 vs PE** | `Machine` 字段相同，易混淆 | 关键判别：PE 必有 `PE\0\0` 签名 + OptionalHeader；COFF 目标文件无 PE 签名、无 OptionalHeader、Section Alignment 典型值不同 |
| **导入库 (`*.lib` / `*-msvc-shared.lib`)** | 误识别为 PE DLL/EXE | 检测：COFF 格式、含长文件名字符串表、成员为对象文件、无代码节区 → 标记 `import-library`，输出 `filetype=import-lib`，不参与架构投票 |
| **Polyglot/多格式文件** | 同时匹配多种魔数 (如 ZIP+PE、PDF+ELF) | 按魔数偏移优先级：偏移 0 处魔数优先；若 0 处无魔数但偏移 N 处有 → 标记 `polyglot-suspect`，仅解析偏移 0 格式 |
| **大端/小端混淆** | ELF `EI_DATA` 与实际不符、Mach-O 魔数字节序 | ELF: 以 `EI_DATA` 为准解析后续字段；Mach-O: 魔数固定大端，头部字段按魔数隐含字节序；PE: 固定小端 |
| **RISC-V / LoongArch 新架构** | 映射表缺失导致 `unknown` | 预留扩展映射表机制，支持运行时加载 JSON 映射文件；未知 `e_machine` 输出 `isa=unknown, raw_machine=0xXXXX` |
| **Android / BSD 变体** | `EI_OSABI` 值重叠或为 0 (SysV) | 结合 `.note.ABI-tag`、动态库路径 (`/system/lib` vs `/usr/lib`)、`DT_RUNPATH`、构建 ID 综合判别；输出 `abi=android\|freebsd\|openbsd\|netbsd\|linux` |

---

## 6. 输出数据结构规范

### 6.1 单架构结果 (JSON)
```json
{
  "format": "ELF|PE|Mach-O|COFF_OBJ|AR|UNKNOWN",
  "isa": "x86|x86_64|arm32|aarch64|riscv32|riscv64|mips32|mips64|loongarch32|loongarch64|unknown",
  "bits": 32|64|null,
  "endian": "little|big|null",
  "abi": "linux|windows|macos|freebsd|openbsd|netbsd|android|unknown|null",
  "filetype": "executable|shared-lib|static-lib|object|core|import-lib|unknown|null",
  "confidence": 0.0~1.0,
  "evidence": [
    {"type": "header_field|section_pattern|instruction_pattern|relocation_type|dynamic_link|heuristic",
     "field": "e_machine|Machine|cputype|section_names|entry_insns|reloc_types|interp_path|...",
     "value": "62|0x8664|CPU_TYPE_ARM64|[.text,.data,.bss]|push rbp; mov rbp,rsp|R_X86_64_*|/lib64/ld-linux-x86-64.so.2|...",
     "weight": 0.0~1.0}
  ],
  "warnings": ["packed", "truncated", "fat-binary", "cross-compiled", "minimal", "polyglot-suspect", "import-library"],
  "partial": false,
  "raw_fields": {"e_machine": 62, "ei_class": 2, "ei_data": 1, "ei_osabi": 3, ...}
}
```

### 6.2 多架构结果 (Fat Binary / ar 归档)
```json
{
  "format": "MACHO_FAT|AR",
  "architectures": [
    {"offset": 0x1000, "size": 123456, "result": { /* 单架构结果 */ }},
    {"offset": 0x20000, "size": 234567, "result": { /* 单架构结果 */ }}
  ],
  "warnings": ["fat-binary"]
}
```

### 6.3 JSON Schema (草案)
```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "type": "object",
  "oneOf": [
    { "$ref": "#/definitions/SingleResult" },
    { "$ref": "#/definitions/MultiArchResult" }
  ],
  "definitions": {
    "SingleResult": {
      "type": "object",
      "required": ["format", "isa", "confidence", "evidence"],
      "properties": {
        "format": {"enum": ["ELF","PE","Mach-O","COFF_OBJ","AR","UNKNOWN"]},
        "isa": {"enum": ["x86","x86_64","arm32","aarch64","riscv32","riscv64","mips32","mips64","loongarch32","loongarch64","unknown"]},
        "bits": {"type": ["integer","null"], "enum": [32,64,null]},
        "endian": {"enum": ["little","big",null]},
        "abi": {"enum": ["linux","windows","macos","freebsd","openbsd","netbsd","android","unknown",null]},
        "filetype": {"enum": ["executable","shared-lib","static-lib","object","core","import-lib","unknown",null]},
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "evidence": {"type": "array", "items": {"$ref": "#/definitions/Evidence"}},
        "warnings": {"type": "array", "items": {"type": "string"}},
        "partial": {"type": "boolean", "default": false},
        "raw_fields": {"type": "object"}
      }
    },
    "MultiArchResult": {
      "type": "object",
      "required": ["format", "architectures"],
      "properties": {
        "format": {"enum": ["MACHO_FAT","AR"]},
        "architectures": {"type": "array", "items": {"$ref": "#/definitions/ArchSlice"}},
        "warnings": {"type": "array", "items": {"type": "string"}}
      }
    },
    "ArchSlice": {
      "type": "object",
      "required": ["offset", "size", "result"],
      "properties": {
        "offset": {"type": "integer"},
        "size": {"type": "integer"},
        "result": {"$ref": "#/definitions/SingleResult"}
      }
    },
    "Evidence": {
      "type": "object",
      "required": ["type", "field", "value", "weight"],
      "properties": {
        "type": {"enum": ["header_field","section_pattern","instruction_pattern","relocation_type","dynamic_link","heuristic"]},
        "field": {"type": "string"},
        "value": {"type": "string"},
        "weight": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "details": {"type": "object"}  // 实际输出额外包含 details 键（原始解析值，便于调试）
      }
    }
  }
}
```

---

## 7. 测试验证方案

### 7.1 回归测试矩阵 (基于 `raw/` 语料库)
| 平台 | 编译器 | 位宽 | 文件类型 | 期望识别 |
|------|--------|------|----------|----------|
| linux-x64 | gcc | 64 | dynamic/shared/static/static_app | ELF, x86_64, 64, linux |
| linux-x86 | gcc | 32 | dynamic/shared/static/static_app | ELF, x86, 32, linux |
| linux-arm64 | gcc | 64 | dynamic/shared/static/static_app | ELF, aarch64, 64, linux |
| macos-x64 | clang | 64 | dynamic/shared/static/static_app | Mach-O, x86_64, 64, macos |
| macos-arm64 | clang | 64 | dynamic/shared/static/static_app | Mach-O, aarch64, 64, macos |
| windows-x64 | msvc | 64 | dynamic/shared/static_app | PE, x86_64, 64, windows |
| windows-x86 | msvc | 32 | dynamic/shared/static_app | PE, x86, 32, windows |
| windows-arm64 | msvc | 64 | dynamic/shared/static_app | PE, aarch64, 64, windows |

**忽略项**：`*-msvc-shared.lib` (导入库) → 期望 `filetype=import-lib` 或跳过

### 7.2 验收指标
- **准确率**：格式/ISA/位宽/ABI 四字段全匹配 ≥ 95%
- **置信度分布**：correct samples 平均 confidence ≥ 0.9；错误样本 confidence < 0.6
- **零误报**：unknown 样本不输出错误确定性结果

### 7.3 边界样本扩展 (手工构造/获取)
> **实现状态**：以下边界样本当前均**无测试覆盖**（待实现）；`_is_minimal_binary` 等判定逻辑已实现但无对应测试。

| 样本类型 | 构造方法 | 验证点 | 状态 |
|----------|----------|--------|------|
| Mach-O Fat Binary | `lipo -create x86_64.bin arm64.bin -output fat.bin` | 输出双架构列表 | ⏳ 待实现 |
| UPX 加壳 ELF/PE | `upx --best sample` | `warnings` 含 `packed`，confidence 降级 | ⏳ 待实现 |
| 截断文件 | `head -c $((size/2)) sample > trunc.bin` | `partial=true`，已解析字段正确 | ⏳ 待实现 |
| 最小化 ELF | `strip -s -R .comment -R .note.* sample` | 无 `.interp`/符号表仍正确识别 | ⏳ 待实现 |
| 交叉编译样本 | 交叉工具链编译 | `warnings` 含 `cross-compiled`，target ABI 正确 | ⏳ 待实现 |
| COFF 目标文件 | `cl /c /Foobj.obj src.c` | 识别为 `COFF_OBJ` 而非 PE | ⏳ 待实现 |
| 导入库 | 现有 `*-msvc-shared.lib` | 识别为 `import-lib` | ✅ 已实现（TestImportLibraries） |

### 7.4 自动化测试脚本结构
> **实际实现**：`tests/test_regression.py`（471 行），按职责拆分为多个测试类：

```python
# tests/test_regression.py
class TestSampleIdentification:        # 参数化样本识别（当前参数表为空，由 test_all_matched_samples 承担）
    @pytest.mark.parametrize("sample,expected", [], ids=...)
    def test_sample_identification(self, sample, expected): ...

class TestAllMatchedSamples:           # 全量回归：遍历 load_corpus 匹配地面真值
    def test_all_matched_samples(self): ...
    # 四字段断言 + confidence >= 0.85（HIGH_CONFIDENCE_THRESHOLD）

class TestPlatformSpecific:            # 8 平台逐一断言
    def test_linux_x64_dynamic(self): ...
    def test_linux_x86_dynamic(self): ...
    def test_linux_arm64_dynamic(self): ...
    def test_macos_x64_dynamic(self): ...
    def test_macos_arm64_dynamic(self): ...
    def test_windows_x64_dynamic(self): ...
    def test_windows_x86_dynamic(self): ...
    def test_windows_arm64_dynamic(self): ...

class TestFileTypeVariants:            # 21 组 (platform, variant) 参数化
    @pytest.mark.parametrize("platform,variant", [...])
    def test_file_type_variant(self, platform, variant): ...

class TestImportLibraries:              # 导入库单独测试（比设计更严格）
    def test_msvc_shared_lib(self): ...

class TestEvidenceCollection:           # 证据非空断言
    def test_evidence_present(self): ...

class TestWarnings:                     # 干净样本无假警告
    def test_no_false_warnings_on_clean_samples(self): ...

class TestPerformance:                  # 识别速度
    def test_identification_speed(self): ...
```

**运行结果**：`47 passed, 1 skipped`（1 skipped 为环境相关样本）。

---

## 8. 实现语言推荐与生态对比

| 维度 | **Python (首选)** | **Go (备选)** | **C++ (备选)** |
|------|-------------------|---------------|----------------|
| **解析库成熟度** | `elftools`/`pefile`/`macholib`/`construct` 覆盖全格式（**评估后未采用**：为满足"不依赖任何外部工具"目标，全部手写解析器） | 标准库 `debug/elf` `debug/pe` `debug/macho` 完整 | LLVM `Object`/`BinaryFormat`、BFD、自写解析器 |
| **原型速度** | 极快 (REPL、动态类型) | 快 (编译快、工具链一体) | 中 (编译慢、模板重) |
| **性能** | 单线程够用；大批量可 `multiprocessing` | 原生并发、GC 友好、单二进制 | 极致、零开销抽象 |
| **分发部署** | 需解释器/打包 | 单二进制、跨平台交叉编译易 | 单二进制、需处理 ABI |
| **测试生态** | `pytest`/`hypothesis` 强 | `testing`/`quickcheck` 尚可 | `gtest`/`catch2` 完善 |
| **指令解码** | `capstone`/`zydis` 绑定完美 | `capstone-go`/`zydis-go` 可用 | LLVM MC / Zydis / Capstone 原生 |
| **推荐场景** | **设计验证、原型、CI 回归、工具脚本** | **CLI 发布、并发批量扫描、嵌入服务** | **高性能引擎、LLVM 集成、大规模生产** |

**落地建议**：
1. **Phase 1 (设计验证)**：✅ 已完成 —— Python 实现核心识别逻辑，`raw/` 全量回归通过（47 passed / 1 skipped）
2. **Phase 2 (CLI 产品化)**：若需分发二进制、高并发扫描，Go 重写或用 `pyoxidizer`/`nuitka` 打包 Python
3. **Phase 3 (库化/集成)**：C++ 核心 + Python/Go binding，接入 LLVM/IDA/Ghidra 生态

**关键第三方库清单 (Python) —— 实际采用情况**：
- `capstone` — ✅ **已采用**（指令解码，条件导入，未安装时静默降级）
- `pytest` — ✅ **已采用**（回归测试套件）
- `elftools` — ❌ 评估后未采用（手写 ELF 解析器替代）
- `pefile` — ❌ 评估后未采用（手写 PE/COFF 解析器替代）
- `macholib` — ❌ 评估后未采用（手写 Mach-O 解析器替代）
- `construct` — ❌ 评估后未采用（手写解析器替代）
- `zydis` — ❌ 未采用（capstone 已覆盖指令解码需求）
- `hypothesis` — ❌ 未采用（当前用参数化 pytest 覆盖）

---

## 9. 格式规范 (文档元规范)

### 9.1 标题层级
- `#` 文档标题
- `##` 一级章节（架构、特征表、流程、算法、边界、输出、测试、实现）
- `###` 二级细节
- `####` 三级（仅用于算法细分步骤）

### 9.2 表格样式
- 统一使用 GitHub Flavored Markdown 管道表格
- 表头加粗，关键列居中对齐
- 宽表可用 HTML `<table>` 兜底
- 代码块内表格保持原样，不转义管道符

### 9.3 Mermaid 图表规范
- 使用 `flowchart TD` 纵向流程图
- 节点形状：`[矩形]` 流程、`{菱形}` 判断、`((圆形))` 开始/结束、`[/平行四边形/]` 输入输出
- 颜色类：`classDef` 定义 `primary`/`secondary`/`warning`/`error` 四类
- 代码块标记 ```mermaid
- 复杂图表拆分为主流程 + 子流程，避免单图过大

### 9.4 代码/伪代码规范
- Python 风格伪代码，缩进 4 空格
- 类型注解可选，关键数据结构用 `TypedDict`/`dataclass` 风格注释
- 代码块标记 ```python

### 9.5 预估篇幅
- 约 4000-6000 字（含表格、Mermaid 图表源码、伪代码、JSON Schema）
- 单文件便于版本管理、全文搜索、PR Review
- 文档结构：元信息 → 架构 → 特征表(含优先级) → 流程图(主+4子) → 算法(9段伪代码) → 边界表(14行) → 输出规范(JSON+Schema) → 测试矩阵 → 实现建议

---

## 10. 关键文件与复用点

| 文件/路径 | 用途 |
|-----------|------|
| `raw/sysprobe-v0.1.0-results.txt` | 地面真值，验证基准 |
| `raw/*/` | 测试语料库（只读） |
| `docs/proj-name-origin.md` | 命名由来与模块划分参考（只读） |
| `.prompts/01.md` | 原始需求（只读） |

---

## 11. 验收标准

1. 文档置于 `docs/machmark-design-spec-v0.1.0.md`（命名规范：`machmark-design-spec-v<版本>.md`）
2. 所有 4 种主流格式（ELF/PE/Mach-O/ar）的判别字段表完整，含优先级与枚举值示例
3. Mermaid 流程图可在 GitHub/GitLab 直接渲染（主流程 + 4 个格式子流程 + 异常分支）
4. 伪代码覆盖主流程 + 4 个关键异常分支（加壳、截断、Fat Binary、导入库）
5. 输出 JSON Schema 与单/多架构示例完整
6. 测试方案可落地执行（Python 原型验证），含回归测试矩阵

---

## 12. 实现状态对照表（v0.1.0 已实现快照）

| 设计条目 | 状态 | 说明 |
|---------|------|------|
| 四层流水线（probe → header → evidence → identify） | ✅ 已实现 | 数据流向与设计一致 |
| 6 类证据类型 + EVIDENCE_WEIGHTS 数值 | ✅ 已实现 | `evidence.py:37-44`，数值完全一致 |
| 加权归一化置信度算法 | ✅ 已实现 | `compute_confidence`，按类型去重取最高权重 |
| 输出 JSON Schema（单架构/多架构） | ✅ 已实现 | evidence 项额外多 `details` 键（向后兼容扩展） |
| 8 平台回归测试矩阵 | ✅ 已实现 | `TestPlatformSpecific` 8 测试 + `TestFileTypeVariants` 21 组参数化 |
| 导入库识别 | ✅ 已实现 | `TestImportLibraries` 3 测试（比设计更严格） |
| 多架构显式 header 匹配 | ✅ 已实现 | 重构新增：`parsed_by_format` + `candidates.pop`（identify.py） |
| capstone 指令采样 | ✅ 已实现 | 8 ISA × 30+ 特征模式，条件导入降级 |
| ar 归档递归展开 + 循环检测 | ✅ 已实现 | `visited` 集合 + GNU/BSD 长文件名两遍扫描 |
| header.py 门面化拆分 | ✅ 已实现 | 1716 行 → 117 行门面 + 4 个 formats/*.py |
| `partial` 标志生效 | ⏳ 待实现 | 截断时仅在 `raw_fields['error']` 记录，`partial` 恒为 `false` |
| 边界样本测试（Fat/UPX/截断/最小化/交叉编译/COFF） | ⏳ 待实现 | 判定逻辑已实现（`_is_minimal_binary` 等），测试零覆盖 |
| MINIMAL 权重表接线 | ⏳ 待实现 | `MINIMAL_EVIDENCE_WEIGHTS` 已定义，`identify` 调用未传该表 |
| 边界样本构造（corpus 职责） | ⏳ 待实现 | `testing/corpus.py` 仅提供语料加载，无构造逻辑 |