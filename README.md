# Machmark

> 静态二进制架构与格式识别器 —— "Read the machine mark, not the filename"

Machmark 是一个纯字节静态分析工具，仅解析二进制文件的原始字节即可识别其架构（ISA）、位宽、ABI 和文件格式，**不依赖任何外部工具**（readelf / objdump / file 等）。

## 功能特性

### 支持的格式

| 格式 | 说明 |
|------|------|
| ELF | Linux / *BSD 可执行文件、共享库、静态库 |
| PE / COFF | Windows PE32/PE32+ 可执行文件、DLL、导入库、目标文件 |
| Mach-O | macOS / iOS 可执行文件、动态库、Fat/Universal Binary |
| ar 归档 | 静态库（递归解析成员） |

### 支持的 ISA

x86 · x86_64 · arm32 · aarch64 · riscv32 · riscv64 · mips32 · mips64 · loongarch32 · loongarch64

### 支持的 ABI

linux · windows · macos · freebsd · openbsd · netbsd · android

### 四层流水线架构

```
魔数识别 → 格式解析 → 证据采集 → 置信度投票
  probe      header     evidence    identify
```

- **probe**：魔数识别与格式分派，支持 Fat Binary / ar 归档递归展开
- **header**：ELF/PE/Mach-O/COFF 头部解析与 ISA/ABI 映射表
- **evidence**：6 类证据采集（header_field / section_pattern / instruction_pattern / relocation_type / dynamic_link / heuristic）与加权投票
- **identify**：统一入口，串联四层流水线，输出单架构或多架构结果

## 环境要求

- Python ≥ 3.10

## 安装

### 方式一：开发模式（推荐）

```bash
git clone <repository-url> machmark
cd machmark
pip install -e .
```

安装后可直接使用 CLI 命令 `machmark`。

### 方式二：手动安装依赖

```bash
pip install -r requirements.txt
export PYTHONPATH=src   # Linux/macOS
# 或 Windows PowerShell: $env:PYTHONPATH="src"
```

## 使用示例

### CLI

```bash
# 识别单个文件（id 是 identify 的别名）
machmark id path/to/binary
machmark identify path/to/binary

# JSON 输出
machmark id path/to/binary --json

# 详细解释（含证据明细）
machmark id path/to/binary --explain

# 批量识别
machmark batch file1 file2 file3

# 仅探测格式（不解析头部）
machmark probe path/to/binary
```

### Python API

```python
from machmark import identify_file

result = identify_file("path/to/binary")
print(result["format"])     # ELF / PE / Mach-O / AR / ...
print(result["isa"])        # x86_64 / aarch64 / ...
print(result["bits"])       # 32 / 64
print(result["abi"])       # linux / windows / macos / ...
print(result["confidence"]) # 0.0 ~ 1.0
```

## 测试

### 1. 下载测试语料

测试语料由 [sysprobe-lab](https://github.com/jxsword/sysprobe-lab) 生成，完整产物包下载地址：

```
https://github.com/jxsword/sysprobe-lab/releases/download/v0.1.0/sysprobe-all-v0.1.0.zip
```

**使用 curl 下载**（支持断点续传 `-C -` 与代理 `-x`）：

```bash
# 不使用代理
curl -L -C - -o sysprobe-all.zip \
  https://github.com/jxsword/sysprobe-lab/releases/download/v0.1.0/sysprobe-all-v0.1.0.zip

# 指定 HTTP 代理
curl -L -C - -x http://127.0.0.1:7890 -o sysprobe-all.zip \
  https://github.com/jxsword/sysprobe-lab/releases/download/v0.1.0/sysprobe-all-v0.1.0.zip

unzip sysprobe-all.zip -d raw/
```

**使用 wget 下载**（支持断点续传 `-c` 与代理 `-e`）：

```bash
# 不使用代理
wget -c -O sysprobe-all.zip \
  https://github.com/jxsword/sysprobe-lab/releases/download/v0.1.0/sysprobe-all-v0.1.0.zip

# 指定 HTTP 代理
wget -c -e use_proxy=yes -e https_proxy=http://127.0.0.1:7890 -O sysprobe-all.zip \
  https://github.com/jxsword/sysprobe-lab/releases/download/v0.1.0/sysprobe-all-v0.1.0.zip

unzip sysprobe-all.zip -d raw/
```

> **注意**：`raw/` 目录已在 `.gitignore` 中，克隆仓库后需手动下载语料到 `raw/` 目录。

### 2. 运行测试

```bash
python -m pytest tests/test_regression.py -v
```

### 验收标准

- 四字段（format / isa / bits / abi）全匹配 ≥ 95%
- 正确样本 confidence ≥ 0.85

## 卸载

```bash
pip uninstall machmark
```

## 项目结构

```
machmark/
├── src/
│   └── machmark/
│       ├── __init__.py         # 公共 API 导出
│       ├── probe.py            # 魔数识别与格式分派
│       ├── header.py           # 头部解析门面（parse_header 分派器）
│       ├── evidence.py         # 6 类证据采集与加权投票
│       ├── identify.py         # 统一入口
│       ├── cli.py              # CLI 命令行接口
│       ├── _bytes.py           # 统一字节读取工具
│       ├── types.py            # ISA/ABI/Endian/FileType 枚举与映射表
│       ├── formats/            # 各格式解析器（内部实现）
│       │   ├── __init__.py
│       │   ├── elf.py
│       │   ├── pe.py
│       │   ├── macho.py
│       │   └── coff.py
│       └── testing/            # 仅测试使用
│           ├── __init__.py
│           └── corpus.py       # 语料加载与地面真值解析
├── tests/
│   ├── __init__.py
│   └── test_regression.py      # 回归测试套件
├── docs/
│   └── machmark-design-spec-v0.1.0.md  # 设计文档
├── raw/                        # 测试语料（不入库，需手动下载）
├── pyproject.toml              # 打包配置
├── requirements.txt            # 依赖清单
└── README.md
```

## 设计文档

详细设计规范见 [`docs/machmark-design-spec-v0.1.0.md`](docs/machmark-design-spec-v0.1.0.md)。

## License

MIT
