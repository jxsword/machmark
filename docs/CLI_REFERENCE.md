# Machmark CLI 命令参考手册

> 完整的命令选项、输出结构示例、字段说明与多架构示例。

---

## 目录

- [通用选项](#通用选项)
- [`id` / `identify`](#id--identify---识别单个文件)
- [`batch`](#batch---批量识别)
- [`probe`](#probe---仅格式探测)
- [`header`](#header---仅头部解析)
- [`evidence`](#evidence---仅证据汇总)
- [`version`](#version---版本信息)
- [输出格式控制](#输出格式控制)
- [多架构文件示例](#多架构文件示例)

---

## 通用选项

| 选项 | 说明 |
|------|------|
| `--version` | 显示版本并退出 |
| `--help` | 显示帮助并退出 |
| `--json` | 输出完整 JSON 结构（`id`、`batch`、`evidence`、`header`、`probe` 支持） |
| `--explain` | 输出人类可读的详细解释（仅 `id`/`identify`） |
| `--raw-fields/--no-raw-fields` | 包含/排除原始头部字段（默认包含，仅 `id`/`identify`/`header`） |
| `--evidence/--no-evidence` | 包含/排除证据明细（默认包含，仅 `id`/`identify`） |

---

## `id` / `identify` —— 识别单个文件

```bash
machmark id path/to/binary
# 别名
machmark identify path/to/binary
```

### 默认输出（简洁行）

```
raw\linux-x64-64-gcc\sysprobe-linux-x64-64-gcc-dynamic: ELF x86_64 64-bit linux [shared-lib] confidence=93% (high)
```

| 字段 | 说明 |
|------|------|
| `ELF` | 文件格式 |
| `x86_64` | ISA（指令集架构） |
| `64-bit` | 位宽 |
| `linux` | ABI（目标操作系统） |
| `shared-lib` | 文件类型 |
| `confidence=93% (high)` | 置信度及等级（high ≥ 85%、medium ≥ 60%、low < 60%） |

---

### `--json` —— 完整结构化输出

```json
{
  "format": "ELF",
  "isa": "x86_64",
  "bits": 64,
  "endian": "little",
  "abi": "linux",
  "filetype": "shared-lib",
  "confidence": 0.9263,
  "evidence": [
    {
      "type": "header_field",
      "field": "e_machine",
      "value": "62 (x86_64)",
      "weight": 0.95,
      "details": { "e_machine": 62, "isa": "x86_64" }
    },
    {
      "type": "section_pattern",
      "field": "section_names",
      "value": "interpreter",
      "weight": 0.95,
      "details": { "section": ".interp" }
    },
    {
      "type": "instruction_pattern",
      "field": "entry_insns",
      "value": "x86_64_rip_relative",
      "weight": 0.8,
      "details": { "mnemonic": "lea", "op_str": "rdi, [rip - 0xcf]", "address": 4520 }
    },
    {
      "type": "relocation_type",
      "field": "reloc_types",
      "value": "13/13 match ISA=x86_64",
      "weight": 1.0,
      "details": { "matched_types": [8, 6, 7], "total": 13 }
    },
    {
      "type": "dynamic_link",
      "field": "interp_path",
      "value": "/lib64/ld-linux-x86-64.so.2",
      "weight": 0.9,
      "details": { "path": "/lib64/ld-linux-x86-64.so.2" }
    }
  ],
  "warnings": [],
  "partial": false,
  "raw_fields": {
    "ei_class": 2,
    "ei_data": 1,
    "ei_version": 1,
    "ei_osabi": 0,
    "e_type": 3,
    "e_machine": 62,
    ...
  }
}
```

**字段说明**：

| 字段 | 说明 |
|------|------|
| `evidence.type` | 证据类型：`header_field`/`section_pattern`/`instruction_pattern`/`relocation_type`/`dynamic_link`/`heuristic` |
| `weight` | 该证据在加权投票中的权重（0~1） |
| `details` | 原始解析值，便于调试 |
| `raw_fields` | 头部解析的原始字段（仅当 `--raw-fields` 为 true 时包含） |
| `warnings` | 警告列表（如 `packed`、`truncated`、`fat-binary`、`cross-compiled`、`minimal` 等） |
| `partial` | 是否为部分解析（文件截断时为 true） |

---

### `--explain` —— 人类可读的详细解释

```
Format: ELF
ISA: x86_64
Bits: 64
Endian: little
ABI: linux
File Type: shared-lib
Confidence: 92.63% (high)

Evidence:
  header_field:
    - e_machine: 62 (x86_64) (weight: 0.95)
    - ei_class: 64-bit (weight: 0.95)
    - ei_data: little (weight: 0.90)
    - ei_osabi: 0 (linux) (weight: 0.80)
    - e_type: 3 (shared-lib) (weight: 0.85)
  section_pattern:
    - section_names: note_section (weight: 0.70)
    - section_names: interpreter (weight: 0.95)
    ...
  instruction_pattern:
    - entry_insns: x86_64_rip_relative (weight: 0.80)
    - entry_insns: x86_64_call (weight: 0.80)
  relocation_type:
    - reloc_types: 13/13 match ISA=x86_64 (weight: 1.00)
  dynamic_link:
    - interp_path: /lib64/ld-linux-x86-64.so.2 (weight: 0.90)
    - abi_hint: linux (weight: 0.80)
```

按证据类型分组，显示每条证据的字段、值、权重。

---

## `batch` —— 批量识别

```bash
machmark batch file1 file2 file3
machmark batch file1 file2 file3 --json
```

### 默认输出（逐行简洁）

```
raw\linux-x64-64-gcc\sysprobe-linux-x64-64-gcc-dynamic: ELF x86_64 64-bit linux [shared-lib] confidence=93% (high)
raw\macos-x64-64-clang\sysprobe-macos-x64-64-clang-dynamic: Mach-O x86_64 64-bit macos [executable] confidence=92% (high)
raw\windows-x64-64-msvc\sysprobe-windows-x64-64-msvc-dynamic.exe: PE x86_64 64-bit windows [executable] confidence=91% (high)
```

### `--json` 输出（数组）

```json
[
  {
    "_path": "raw\\linux-x64-64-gcc\\sysprobe-linux-x64-64-gcc-dynamic",
    "format": "ELF",
    "isa": "x86_64",
    "bits": 64,
    "endian": "little",
    "abi": "linux",
    "filetype": "shared-lib",
    "confidence": 0.9263,
    ...
  },
  {
    "_path": "raw\\macos-x64-64-clang\\sysprobe-macos-x64-64-clang-dynamic",
    "format": "Mach-O",
    "isa": "x86_64",
    "bits": 64,
    "endian": "little",
    "abi": "macos",
    "filetype": "executable",
    "confidence": 0.9214,
    ...
  }
]
```

每个元素结构同 `id --json`，额外包含 `_path` 字段。

---

## `probe` —— 仅格式探测（极快）

```bash
machmark probe path/to/binary
machmark probe path/to/binary --json
```

### 默认输出

```
File: raw\linux-x64-64-gcc\sysprobe-linux-x64-64-gcc-dynamic
Format: ELF
Offset: 0x0
Size: 16136
```

| 字段 | 说明 |
|------|------|
| `Format` | 检测到的格式：`ELF`/`PE`/`Mach-O`/`Mach-O (Fat)`/`COFF_OBJ`/`AR`/`UNKNOWN` |
| `Offset` | 魔数起始偏移（十六进制） |
| `Size` | 文件/切片大小（字节） |

仅魔数识别，不解析头部，适合大批量预筛选。

### `--json` 输出

```json
{
  "format": "ELF",
  "offset": 0,
  "size": 16136,
  "warnings": []
}
```

---

## `header` —— 仅头部解析

```bash
machmark header path/to/binary
machmark header path/to/binary --json
```

### 默认输出

```
File: raw\linux-x64-64-gcc\sysprobe-linux-x64-64-gcc-dynamic
Format: ELF
  isa: ISA.X86_64
  bits: 64
  endian: Endian.LITTLE
  abi: ABI.LINUX
  filetype: FileType.SHARED_LIB
  e_machine: 62
  ei_class: 2
  ei_data: 1
  ei_osabi: 0
  e_type: 3
  e_entry: 4496
  phoff: 64
  shoff: 14152
  phentsize: 56
  phnum: 14
  shentsize: 64
  shnum: 31
  shstrndx: 30
  interp: /lib64/ld-linux-x86-64.so.2
  notes: [...]
  dynlibs: []
  sections: [...]
  relocations: [...]

Raw fields:
  ei_class: 2
  ei_data: 1
  ...
```

包含：格式、ISA、位宽、字节序、ABI、文件类型、所有关键头部字段、program/section headers 摘要、段表、重定位表、动态库、Notes、原始字段。

### `--json` 输出

```json
{
  "format": "ELF",
  "isa": "x86_64",
  "bits": 64,
  "endian": "little",
  "abi": "linux",
  "filetype": "shared-lib",
  "e_machine": 62,
  "ei_class": 2,
  "ei_data": 1,
  "ei_osabi": 0,
  "e_type": 3,
  "e_entry": 4496,
  "phoff": 64,
  "shoff": 14152,
  "phentsize": 56,
  "phnum": 14,
  "shentsize": 64,
  "shnum": 31,
  "shstrndx": 30,
  "interp": "/lib64/ld-linux-x86-64.so.2",
  "notes": [...],
  "dynlibs": [],
  "sections": [...],
  "relocations": [...],
  "raw_fields": { ... }
}
```

---

## `evidence` —— 仅证据汇总（按类型分组）

```bash
machmark evidence path/to/binary
machmark evidence path/to/binary --json
```

### 默认输出

```
File: raw\linux-x64-64-gcc\sysprobe-linux-x64-64-gcc-dynamic
Format: ELF

header_field (5):
  - e_machine: 62 (x86_64) (weight: 0.95)
  - ei_class: 64-bit (weight: 0.95)
  - ei_data: little (weight: 0.90)
  - ei_osabi: 0 (linux) (weight: 0.80)
  - e_type: 3 (shared-lib) (weight: 0.85)

section_pattern (17):
  - section_names: note_section (weight: 0.70)
  - section_names: interpreter (weight: 0.95)
  - section_names: gnu_hash (weight: 0.70)
  - section_names: dynsym_section (weight: 0.80)
  - section_names: dynstr_section (weight: 0.80)
  - section_names: rela_section (weight: 0.70)
  - section_names: init_section (weight: 0.60)
  - section_names: plt_section (weight: 0.80)
  - section_names: code_section (weight: 0.90)
  - section_names: fini_section (weight: 0.60)
  - section_names: rodata_section (weight: 0.60)
  - section_names: eh_frame_hdr (weight: 0.60)
  - section_names: eh_frame (weight: 0.70)
  - section_names: dynamic_section (weight: 0.90)
  - section_names: got_section (weight: 0.70)
  - section_names: data_section (weight: 0.70)
  - section_names: bss_section (weight: 0.70)

instruction_pattern (2):
  - entry_insns: x86_64_rip_relative (weight: 0.80)
  - entry_insns: x86_64_call (weight: 0.80)

relocation_type (1):
  - reloc_types: 13/13 match ISA=x86_64 (weight: 1.00)

dynamic_link (2):
  - interp_path: /lib64/ld-linux-x86-64.so.2 (weight: 0.90)
  - abi_hint: linux (weight: 0.80)
```

按 6 大证据类型分组，显示每条证据的字段、值、权重。

### `--json` 输出

```json
{
  "file": "raw\\linux-x64-64-gcc\\sysprobe-linux-x64-64-gcc-dynamic",
  "format": "ELF",
  "evidence": {
    "header_field": [
      {"field": "e_machine", "value": "62 (x86_64)", "weight": 0.95, "details": {...}},
      ...
    ],
    "section_pattern": [...],
    "instruction_pattern": [...],
    "relocation_type": [...],
    "dynamic_link": [...]
  }
}
```

---

## `version` —— 版本信息

```bash
machmark version
```

```
machmark 0.1.0
Static binary architecture and format identifier
```

---

## 输出格式控制

| 选项 | 适用命令 | 说明 |
|------|----------|------|
| `--json` | `id`、`batch`、`probe`、`header`、`evidence` | 输出完整 JSON（含所有字段） |
| `--explain` | `id`、`identify` | 人类可读的详细解释 |
| `--raw-fields/--no-raw-fields` | `id`、`identify`、`header` | 包含/排除 `raw_fields`（默认包含） |
| `--evidence/--no-evidence` | `id`、`identify` | 包含/排除 `evidence` 数组（默认包含） |

---

## 多架构文件示例

### AR 静态库

```bash
machmark id raw/linux-x64-64-gcc/sysprobe-linux-x64-64-gcc-static.a --explain
```

```
Format: AR (multi-architecture)
Architectures found: 2
  [0] Offset: 0x122, Size: 2016
      Format: ELF, ISA: x86_64, Bits: 64, ABI: linux
      Confidence: 94.33% (high)
  [1] Offset: 0x93e, Size: 3280
      Format: ELF, ISA: x86_64, Bits: 64, ABI: linux
      Confidence: 94.33% (high)
```

### Mach-O Fat Binary

```bash
machmark id path/to/fat-binary --explain
```

```
Format: MACHO_FAT (multi-architecture)
Architectures found: 2
  [0] Offset: 0x1000, Size: 123456
      Format: Mach-O, ISA: x86_64, Bits: 64, ABI: macos
      Confidence: 93.21% (high)
  [1] Offset: 0x20000, Size: 234567
      Format: Mach-O, ISA: aarch64, Bits: 64, ABI: macos
      Confidence: 92.87% (high)
```

### JSON 模式下的多架构结构

```json
{
  "format": "AR",
  "architectures": [
    {
      "offset": 290,
      "size": 2016,
      "result": {
        "format": "ELF",
        "isa": "x86_64",
        "bits": 64,
        "endian": "little",
        "abi": "linux",
        "filetype": "object",
        "confidence": 0.9433,
        ...
      }
    },
    {
      "offset": 2366,
      "size": 3280,
      "result": {
        "format": "ELF",
        "isa": "x86_64",
        "bits": 64,
        "endian": "little",
        "abi": "linux",
        "filetype": "object",
        "confidence": 0.9433,
        ...
      }
    }
  ],
  "warnings": ["ar-archive"]
}
```

| 字段 | 说明 |
|------|------|
| `format` | `AR` 或 `MACHO_FAT` |
| `architectures` | 数组，每项含 `offset`、`size`、`result` |
| `result` | 单架构完整识别结果（同单文件 `id --json`） |
| `warnings` | 如 `ar-archive`、`fat-binary` |

---

## 证据类型与权重速查

| 证据类型 | 权重（默认） | 权重（最小二进制） | 说明 |
|----------|-------------|-------------------|------|
| `header_field` | 0.55 | 0.70 | 魔数、e_machine、ei_class、ei_data、ei_osabi、e_type 等 |
| `section_pattern` | 0.15 | 0.10 | 节区名模式（.interp、.dynsym、.text、.plt 等） |
| `instruction_pattern` | 0.15 | 0.10 | 入口点指令模式（RIP 相对、CALL 等） |
| `relocation_type` | 0.05 | 0.05 | 重定位类型与 ISA 的匹配度 |
| `dynamic_link` | 0.05 | 0.03 | 解释器路径、DT_NEEDED 库名模式 |
| `heuristic` | 0.05 | 0.02 | 加壳检测、最小二进制、交叉编译启发式 |

**置信度分级**：
- `high` ≥ 0.85
- `medium` ≥ 0.60
- `low` < 0.60

---

## Python API

```python
from machmark import identify_file, identify

# 单文件
result = identify_file("path/to/binary")
print(result["format"], result["isa"], result["bits"], result["abi"], result["confidence"])

# 字节流
with open("path/to/binary", "rb") as f:
    data = f.read()
result = identify(data)

# 选项
from machmark.identify import IdentifyOptions
opts = IdentifyOptions(include_raw_fields=False, include_evidence=False)
result = identify_file("path/to/binary", opts)

# 批量
from machmark import identify_batch
results = identify_batch(["file1", "file2", "file3"])

# JSON 格式化
from machmark import format_json
print(format_json(result))

# 人类可读解释
from machmark import explain_result
print(explain_result(result))
```

---

## 相关文档

- [README.md](../README.md) — 项目简介、安装、快速上手
- [ARCHITECTURE.md](../ARCHITECTURE.md) — 工程目录结构、四层流水线、模块职责
- [设计规范](machmark-design-spec-v0.1.0.md) — 详细设计文档