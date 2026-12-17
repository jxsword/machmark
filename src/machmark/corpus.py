"""
Corpus loading and ground truth parsing for regression testing.
"""

from __future__ import annotations
import re
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any, Tuple
from pathlib import Path


@dataclass
class CorpusSample:
    """Single test sample from corpus."""
    path: Path
    platform: str  # e.g., "linux-x64-64-gcc"
    variant: str   # e.g., "dynamic", "shared", "static", "static_app"
    filename: str
    # Expected results (from ground truth)
    expected_format: Optional[str] = None
    expected_isa: Optional[str] = None
    expected_bits: Optional[int] = None
    expected_abi: Optional[str] = None
    # Flags
    is_import_lib: bool = False


@dataclass
class GroundTruth:
    """Parsed ground truth from sysprobe results."""
    samples: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    # Key format: "sysprobe-linux-x64-64-gcc-dynamic"


def load_corpus(root: Union[str, Path]) -> List[CorpusSample]:
    """
    Load all test samples from raw/ directory.

    Args:
        root: Root directory containing platform subdirectories

    Returns:
        List of CorpusSample objects
    """
    root = Path(root)
    samples = []

    # Platform directories
    platform_dirs = [
        "linux-x64-64-gcc",
        "linux-x86-32-gcc",
        "linux-arm64-64-gcc",
        "macos-x64-64-clang",
        "macos-arm64-64-clang",
        "windows-x64-64-msvc",
        "windows-x86-32-msvc",
        "windows-arm64-64-msvc",
    ]

    for platform in platform_dirs:
        platform_path = root / platform
        if not platform_path.exists():
            continue

        for file_path in platform_path.iterdir():
            if not file_path.is_file():
                continue
            if file_path.name.endswith('.txt') or file_path.name.endswith('.run.txt'):
                continue  # Skip run logs

            # Parse variant from filename
            # e.g., sysprobe-linux-x64-64-gcc-dynamic
            prefix = f"sysprobe-{platform}-"
            if file_path.name.startswith(prefix):
                variant = file_path.name[len(prefix):]
            else:
                variant = file_path.stem

            # Check if import library (should be skipped in main regression)
            is_import_lib = file_path.name.endswith('-msvc-shared.lib')

            sample = CorpusSample(
                path=file_path,
                platform=platform,
                variant=variant,
                filename=file_path.name,
                is_import_lib=is_import_lib,
            )
            samples.append(sample)

    return samples


def load_ground_truth(path: Union[str, Path]) -> GroundTruth:
    """
    Parse sysprobe-v0.1.0-results.txt ground truth file.

    Args:
        path: Path to ground truth file

    Returns:
        GroundTruth object with parsed expectations
    """
    path = Path(path)
    gt = GroundTruth()

    if not path.exists():
        return gt

    content = path.read_text(encoding='utf-8')

    # Parse the sysprobe output format
    # Example:
    # === sysprobe-linux-x64-64-gcc ===
    # [sysprobe_dynamic]
    # build_info: os=linux; arch=x64; bits=64; compiler=gcc

    current_platform = None

    # Split by platform sections
    platform_pattern = r'=== (sysprobe-[\w-]+) ==='
    sections = re.split(platform_pattern, content)

    for i in range(1, len(sections), 2):
        platform = sections[i]
        section_content = sections[i + 1] if i + 1 < len(sections) else ""

        # Extract build info for dynamic and static_app
        dynamic_match = re.search(
            r'\[sysprobe_dynamic\]\s*\nbuild_info: os=(\w+); arch=(\w+); bits=(\d+); compiler=\w+',
            section_content
        )
        static_match = re.search(
            r'\[sysprobe_static_app\]\s*\nbuild_info: os=(\w+); arch=(\w+); bits=(\d+); compiler=\w+',
            section_content
        )

        # Map platform to expected values
        # Platform format: sysprobe-linux-x64-64-gcc
        plat_parts = platform.replace('sysprobe-', '').split('-')
        # e.g., ['linux', 'x64', '64', 'gcc']

        if dynamic_match:
            os_name, arch, bits_str = dynamic_match.groups()
            bits = int(bits_str)
            sample_key = f"{platform}-dynamic"
            gt.samples[sample_key] = {
                'format': _os_to_format(os_name),
                'isa': _arch_to_isa(arch),
                'bits': bits,
                'abi': _os_to_abi(os_name),
            }

        if static_match:
            os_name, arch, bits_str = static_match.groups()
            bits = int(bits_str)
            sample_key = f"{platform}-static_app"
            gt.samples[sample_key] = {
                'format': _os_to_format(os_name),
                'isa': _arch_to_isa(arch),
                'bits': bits,
                'abi': _os_to_abi(os_name),
            }

        # Also handle shared and static (same as dynamic for our purposes)
        # The ground truth only shows dynamic and static_app, but shared/static should match
        if dynamic_match:
            for variant in ['shared', 'static']:
                sample_key = f"{platform}-{variant}"
                if sample_key not in gt.samples:
                    os_name, arch, bits_str = dynamic_match.groups()
                    bits = int(bits_str)
                    gt.samples[sample_key] = {
                        'format': _os_to_format(os_name),
                        'isa': _arch_to_isa(arch),
                        'bits': bits,
                        'abi': _os_to_abi(os_name),
                    }

    return gt


def _os_to_format(os_name: str) -> str:
    """Map OS name to binary format."""
    mapping = {
        'linux': 'ELF',
        'windows': 'PE',
        'macos': 'Mach-O',
        'freebsd': 'ELF',
        'openbsd': 'ELF',
        'netbsd': 'ELF',
        'android': 'ELF',
    }
    return mapping.get(os_name.lower(), 'UNKNOWN')


def _arch_to_isa(arch: str) -> str:
    """Map architecture name to ISA."""
    mapping = {
        'x64': 'x86_64',
        'x86': 'x86',
        'x86_64': 'x86_64',
        'arm64': 'aarch64',
        'aarch64': 'aarch64',
        'arm': 'arm32',
        'arm32': 'arm32',
        'riscv64': 'riscv64',
        'riscv32': 'riscv32',
        'mips64': 'mips64',
        'mips32': 'mips32',
        'loongarch64': 'loongarch64',
        'loongarch32': 'loongarch32',
    }
    return mapping.get(arch.lower(), 'unknown')


def _os_to_abi(os_name: str) -> str:
    """Map OS name to ABI."""
    mapping = {
        'linux': 'linux',
        'windows': 'windows',
        'macos': 'macos',
        'freebsd': 'freebsd',
        'openbsd': 'openbsd',
        'netbsd': 'netbsd',
        'android': 'android',
    }
    return mapping.get(os_name.lower(), 'unknown')


def match_samples_to_ground_truth(samples: List[CorpusSample],
                                   ground_truth: GroundTruth) -> List[Tuple[CorpusSample, Dict[str, Any]]]:
    """
    Match corpus samples to ground truth expectations.

    Args:
        samples: List of corpus samples
        ground_truth: Parsed ground truth

    Returns:
        List of (sample, expected_dict) tuples
    """
    matched = []

    for sample in samples:
        # Skip import libraries in main regression
        if sample.is_import_lib:
            continue

        # Build key: sysprobe-linux-x64-64-gcc-dynamic
        key = sample.filename
        # Remove extension for matching
        if key.endswith('.exe') or key.endswith('.dll') or key.endswith('.so') or \
           key.endswith('.dylib') or key.endswith('.a') or key.endswith('.lib'):
            key = key.rsplit('.', 1)[0]

        expected = ground_truth.samples.get(key)
        if expected:
            matched.append((sample, expected))
        else:
            # Try without platform prefix
            alt_key = sample.filename.replace(f"sysprobe-{sample.platform}-", "")
            if alt_key.endswith('.exe') or alt_key.endswith('.dll') or alt_key.endswith('.so') or \
               alt_key.endswith('.dylib') or alt_key.endswith('.a') or alt_key.endswith('.lib'):
                alt_key = alt_key.rsplit('.', 1)[0]
            expected = ground_truth.samples.get(alt_key)
            if expected:
                matched.append((sample, expected))
            else:
                # Try direct match
                expected = ground_truth.samples.get(sample.filename)
                if expected:
                    matched.append((sample, expected))
                else:
                    # Log unmatched for debugging
                    pass

    return matched


def get_regression_matrix() -> List[Dict[str, Any]]:
    """
    Get the expected regression test matrix.

    Returns:
        List of test case expectations
    """
    return [
        # Linux x64
        {'platform': 'linux-x64-64-gcc', 'variant': 'dynamic', 'format': 'ELF', 'isa': 'x86_64', 'bits': 64, 'abi': 'linux'},
        {'platform': 'linux-x64-64-gcc', 'variant': 'shared', 'format': 'ELF', 'isa': 'x86_64', 'bits': 64, 'abi': 'linux'},
        {'platform': 'linux-x64-64-gcc', 'variant': 'static', 'format': 'ELF', 'isa': 'x86_64', 'bits': 64, 'abi': 'linux'},
        {'platform': 'linux-x64-64-gcc', 'variant': 'static_app', 'format': 'ELF', 'isa': 'x86_64', 'bits': 64, 'abi': 'linux'},

        # Linux x86
        {'platform': 'linux-x86-32-gcc', 'variant': 'dynamic', 'format': 'ELF', 'isa': 'x86', 'bits': 32, 'abi': 'linux'},
        {'platform': 'linux-x86-32-gcc', 'variant': 'shared', 'format': 'ELF', 'isa': 'x86', 'bits': 32, 'abi': 'linux'},
        {'platform': 'linux-x86-32-gcc', 'variant': 'static', 'format': 'ELF', 'isa': 'x86', 'bits': 32, 'abi': 'linux'},
        {'platform': 'linux-x86-32-gcc', 'variant': 'static_app', 'format': 'ELF', 'isa': 'x86', 'bits': 32, 'abi': 'linux'},

        # Linux ARM64
        {'platform': 'linux-arm64-64-gcc', 'variant': 'dynamic', 'format': 'ELF', 'isa': 'aarch64', 'bits': 64, 'abi': 'linux'},
        {'platform': 'linux-arm64-64-gcc', 'variant': 'shared', 'format': 'ELF', 'isa': 'aarch64', 'bits': 64, 'abi': 'linux'},
        {'platform': 'linux-arm64-64-gcc', 'variant': 'static', 'format': 'ELF', 'isa': 'aarch64', 'bits': 64, 'abi': 'linux'},
        {'platform': 'linux-arm64-64-gcc', 'variant': 'static_app', 'format': 'ELF', 'isa': 'aarch64', 'bits': 64, 'abi': 'linux'},

        # macOS x64
        {'platform': 'macos-x64-64-clang', 'variant': 'dynamic', 'format': 'Mach-O', 'isa': 'x86_64', 'bits': 64, 'abi': 'macos'},
        {'platform': 'macos-x64-64-clang', 'variant': 'shared', 'format': 'Mach-O', 'isa': 'x86_64', 'bits': 64, 'abi': 'macos'},
        {'platform': 'macos-x64-64-clang', 'variant': 'static', 'format': 'Mach-O', 'isa': 'x86_64', 'bits': 64, 'abi': 'macos'},
        {'platform': 'macos-x64-64-clang', 'variant': 'static_app', 'format': 'Mach-O', 'isa': 'x86_64', 'bits': 64, 'abi': 'macos'},

        # macOS ARM64
        {'platform': 'macos-arm64-64-clang', 'variant': 'dynamic', 'format': 'Mach-O', 'isa': 'aarch64', 'bits': 64, 'abi': 'macos'},
        {'platform': 'macos-arm64-64-clang', 'variant': 'shared', 'format': 'Mach-O', 'isa': 'aarch64', 'bits': 64, 'abi': 'macos'},
        {'platform': 'macos-arm64-64-clang', 'variant': 'static', 'format': 'Mach-O', 'isa': 'aarch64', 'bits': 64, 'abi': 'macos'},
        {'platform': 'macos-arm64-64-clang', 'variant': 'static_app', 'format': 'Mach-O', 'isa': 'aarch64', 'bits': 64, 'abi': 'macos'},

        # Windows x64
        {'platform': 'windows-x64-64-msvc', 'variant': 'dynamic', 'format': 'PE', 'isa': 'x86_64', 'bits': 64, 'abi': 'windows'},
        {'platform': 'windows-x64-64-msvc', 'variant': 'shared', 'format': 'PE', 'isa': 'x86_64', 'bits': 64, 'abi': 'windows'},
        {'platform': 'windows-x64-64-msvc', 'variant': 'static_app', 'format': 'PE', 'isa': 'x86_64', 'bits': 64, 'abi': 'windows'},

        # Windows x86
        {'platform': 'windows-x86-32-msvc', 'variant': 'dynamic', 'format': 'PE', 'isa': 'x86', 'bits': 32, 'abi': 'windows'},
        {'platform': 'windows-x86-32-msvc', 'variant': 'shared', 'format': 'PE', 'isa': 'x86', 'bits': 32, 'abi': 'windows'},
        {'platform': 'windows-x86-32-msvc', 'variant': 'static_app', 'format': 'PE', 'isa': 'x86', 'bits': 32, 'abi': 'windows'},

        # Windows ARM64
        {'platform': 'windows-arm64-64-msvc', 'variant': 'dynamic', 'format': 'PE', 'isa': 'aarch64', 'bits': 64, 'abi': 'windows'},
        {'platform': 'windows-arm64-64-msvc', 'variant': 'shared', 'format': 'PE', 'isa': 'aarch64', 'bits': 64, 'abi': 'windows'},
        {'platform': 'windows-arm64-64-msvc', 'variant': 'static_app', 'format': 'PE', 'isa': 'aarch64', 'bits': 64, 'abi': 'windows'},
    ]


# Import at bottom to avoid circular imports
from typing import Union