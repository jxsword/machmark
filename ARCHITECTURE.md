# Machmark 工程目录结构

```
machmark
├── .gitignore                              Git 忽略规则（构建产物、raw/ 语料）
├── README.md                               项目文档（简介、安装、使用、测试）
├── ARCHITECTURE.md                         工程目录结构说明
├── pyproject.toml                          打包配置（setuptools、CLI 入口、pytest）
├── requirements.txt                        依赖清单
├── docs/
│   └── machmark-design-spec-v0.1.0.md      设计规范（单一权威来源）
├── src/
│   └── machmark/
│       ├── __init__.py                     公共 API 导出入口
│       ├── probe.py                        魔数识别 + 格式分派（Fat/ar 递归）
│       ├── header.py                       头部解析门面（re-export 全部解析器与类型）
│       ├── evidence.py                     6 类证据采集 + 加权置信度投票
│       ├── identify.py                     统一入口，串联四层流水线
│       ├── corpus.py                       语料加载 + 地面真值解析
│       ├── cli.py                          CLI：id/identify/batch/probe
│       ├── _bytes.py                       统一字节读取工具（probe/header/evidence 共用）
│       ├── types.py                        ISA/ABI/Endian/FileType 枚举 + 各格式映射表
│       └── formats/
│           ├── __init__.py                 formats 包标记
│           ├── elf.py                      ELF 头部解析器（ElfInfo 数据类）
│           ├── pe.py                       PE/COFF 头部解析器（PeInfo 数据类）
│           ├── macho.py                    Mach-O 头部解析器（MachoInfo 数据类）
│           └── coff.py                     COFF 目标文件解析器（CoffInfo 数据类）
└── tests/
    ├── __init__.py                         测试包标记
    └── test_regression.py                  回归测试套件（8 平台 × 4 变体）
```

## 四层流水线

```
identify(bytes)                      # identify.py
  └─ probe(bytes)                    # probe.py  魔数识别 → FormatType
      └─ parse_header()              # header.py 格式解析 → ElfInfo/PeInfo/...
          └─ collect_evidence()      # evidence.py  6 类证据采集
              └─ compute_confidence() # evidence.py 加权投票 → confidence
```

## 模块职责

| 模块 | 层 | 职责 |
|------|----|------|
| `probe.py` | 第一层 | 魔数识别（ELF/MZ/Mach-O/FAT/AR/COFF）、格式分派、Fat Binary/ar 归档递归展开 |
| `header.py` | 第二层 | ELF/PE/Mach-O/COFF 头部字段解析、ISA/ABI/Endian/FileType 映射表 |
| `evidence.py` | 第三层 | 6 类证据采集（header_field/section_pattern/instruction_pattern/relocation_type/dynamic_link/heuristic）、加权投票 |
| `identify.py` | 第四层 | 统一入口 `identify(data)`，串联四层流水线，单架构/多架构输出 |
| `corpus.py` | 测试 | `load_corpus` 递归扫描 `raw/`、`load_ground_truth` 解析地面真值、样本匹配 |
| `cli.py` | 接口 | CLI 命令行：`id`/`identify`（--json/--explain）、`batch`、`probe` |

## 数据流向

```
输入字节流
    ↓
[probe] 魔数识别 → 格式分派 (ELF/PE/Mach-O/COFF_OBJ/AR/MACHO_FAT/UNKNOWN)
    ↓
[header] 格式解析器 → 头部字段 + 结构体遍历
    ↓
[evidence] 证据采集器 → 6 类证据
    ↓
[identify] 置信度投票 → 加权求和归一化
    ↓
输出 JSON（单架构 / 多架构列表）
```
