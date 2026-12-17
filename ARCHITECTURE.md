# Machmark 工程目录结构

```
machmark
├── .gitignore                              Git 忽略规则（构建产物、raw/ 语料）
├── README.md                               项目文档（简介、安装、快速上手、测试、文档链接）
├── ARCHITECTURE.md                         工程目录结构说明（本文件）
├── pyproject.toml                          打包配置（setuptools、CLI 入口、pytest）
├── requirements.txt                        依赖清单
├── docs/
│   ├── CLI_REFERENCE.md                    CLI 命令参考手册（完整选项、输出结构、字段、多架构示例）
│   └── machmark-design-spec-v0.1.0.md      设计规范（单一权威来源）
├── src/
│   └── machmark/
│       ├── __init__.py                     公共 API 导出入口
│       ├── probe.py                        第一层：魔数识别 + 格式分派（Fat/ar 递归）
│       ├── header.py                       第二层门面：parse_header 分派器（re-export formats/* + types）
│       ├── evidence.py                     第三层：6 类证据采集 + 加权置信度投票
│       ├── identify.py                     第四层：统一入口，串联四层流水线（显式多架构 header 匹配）
│       ├── cli.py                          CLI 接口：id/identify/batch/probe/header/evidence/version
│       ├── _bytes.py                       统一字节读取工具（probe/header/evidence 共用）
│       ├── types.py                        ISA/ABI/Endian/FileType 枚举 + 所有映射表（FormatType 移至此）
│       ├── formats/                        各格式解析器实现（内部模块）
│       │   ├── __init__.py                 formats 包标记
│       │   ├── elf.py                      ELF 头部解析器（ElfInfo 数据类）
│       │   ├── pe.py                       PE/COFF 头部解析器（PeInfo 数据类）
│       │   ├── macho.py                    Mach-O 头部解析器（MachoInfo 数据类）
│       │   └── coff.py                     COFF 目标文件解析器（CoffInfo 数据类）
│       └── testing/                        仅测试使用
│           ├── __init__.py                 testing 包标记
│           └── corpus.py                   语料加载 + 地面真值解析
└── tests/
    ├── __init__.py                         测试包标记
    └── test_regression.py                  回归测试套件（8 平台 × 4 变体，47 passed/1 skipped）
```

## 四层流水线

```
identify(bytes)                      # identify.py
  └─ probe(bytes)                    # probe.py  魔数识别 → FormatType
      └─ parse_header()              # header.py 门面分派 → formats/*.py 解析器
          └─ collect_evidence()      # evidence.py  6 类证据采集
              └─ compute_confidence() # evidence.py 加权投票 → confidence
```

## 模块职责

| 模块 | 层 | 职责 |
|------|----|------|
| `probe.py` | 第一层 | 魔数识别（ELF/MZ/Mach-O/FAT/AR/COFF）、格式分派、Fat Binary/ar 归档递归展开 |
| `header.py` | 第二层门面 | 统一分派器 `parse_header()`，re-export `formats.*` 解析器与 `types` 类型 |
| `formats/elf.py` | 第二层实现 | ELF 头部解析（ElfInfo）、program/section headers、notes、动态段、重定位 |
| `formats/pe.py` | 第二层实现 | PE/COFF 头部解析（PeInfo）、数据目录、导入/导出表、节区 |
| `formats/macho.py` | 第二层实现 | Mach-O 头部解析（MachoInfo）、load commands、segments、符号表 |
| `formats/coff.py` | 第二层实现 | COFF 目标文件解析（CoffInfo）、节区、重定位、符号表 |
| `evidence.py` | 第三层 | 6 类证据采集（header_field/section_pattern/instruction_pattern/relocation_type/dynamic_link/heuristic）、加权投票 |
| `identify.py` | 第四层 | 统一入口 `identify(data)`，串联四层流水线，显式多架构 header 匹配（parsed_by_format + candidates.pop） |
| `cli.py` | 接口 | CLI 命令行：`id`/`identify`/`batch`/`probe`/`header`/`evidence`/`version` |
| `_bytes.py` | 基础设施 | 统一字节读取工具：read_u16/u32/u64、read_i16/i32、safe_read |
| `types.py` | 基础设施 | 共享枚举与映射表：FormatType/ISA/ABI/Endian/FileType + 所有常量表 |
| `testing/corpus.py` | 测试 | `load_corpus` 递归扫描 `raw/`、`load_ground_truth` 解析地面真值、样本匹配、回归矩阵 |

## 数据流向

```
输入字节流
    ↓
[probe] 魔数识别 → 格式分派 (ELF/PE/Mach-O/COFF_OBJ/AR/MACHO_FAT/UNKNOWN)
    ↓
[header] parse_header() 门面分派 → formats/*.py 解析器 → ElfInfo/PeInfo/MachoInfo/CoffInfo
    ↓
[evidence] 6 类证据采集器 → header_field/section_pattern/instruction_pattern/relocation_type/dynamic_link/heuristic
    ↓
[identify] compute_confidence() 加权求和归一化 → confidence 分级（high/medium/low）
    ↓
输出 JSON（单架构 / 多架构列表）
```

## 关键设计决策

1. **header.py 为门面** — 原 1716 行巨型文件拆分为 `types.py` + 4 个 `formats/*.py` 实现 + 117 行门面 `header.py`，保持向后兼容 API
2. **统一字节工具** — `_bytes.py` 消除 probe.py/header.py/evidence.py 中重复的 struct.unpack 封装
3. **FormatType 独立化** — 移至 `types.py`，probe.py 等改为导入，消除循环依赖风险
4. **测试代码隔离** — `corpus.py` 移至 `testing/` 子包，`__init__.py` 不再导出测试工具
5. **多架构显式匹配** — `_process_multi_arch` 使用 `parsed_by_format` 字典按格式显式匹配 header，替代隐式 `header_idx` 索引
6. **corpus.py 重命名** — 语料加载逻辑移至 `testing/` 子包，测试文件显式导入 `from machmark.testing.corpus import ...`