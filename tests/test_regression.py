"""
Regression tests for Machmark binary identification.
Tests against the raw/ corpus with ground truth from sysprobe.
"""

from __future__ import annotations
import pytest
from pathlib import Path

from machmark import identify_file
from machmark.testing.corpus import load_corpus, load_ground_truth, match_samples_to_ground_truth
from machmark.probe import FormatType
from machmark.header import ISA, ABI, FileType


# Test configuration
CORPUS_ROOT = Path(__file__).parent.parent / "raw"
GROUND_TRUTH_PATH = CORPUS_ROOT / "sysprobe-v0.1.0-results.txt"

# Confidence thresholds
HIGH_CONFIDENCE_THRESHOLD = 0.85
MEDIUM_CONFIDENCE_THRESHOLD = 0.60


@pytest.fixture(scope="session")
def corpus_samples():
    """Load all corpus samples."""
    return load_corpus(CORPUS_ROOT)


@pytest.fixture(scope="session")
def ground_truth():
    """Load ground truth expectations."""
    return load_ground_truth(GROUND_TRUTH_PATH)


@pytest.fixture(scope="session")
def matched_samples(corpus_samples, ground_truth):
    """Match samples to ground truth."""
    return match_samples_to_ground_truth(corpus_samples, ground_truth)


class TestCorpusLoading:
    """Test corpus loading and ground truth parsing."""

    def test_corpus_root_exists(self):
        assert CORPUS_ROOT.exists(), f"Corpus root not found: {CORPUS_ROOT}"

    def test_ground_truth_exists(self):
        assert GROUND_TRUTH_PATH.exists(), f"Ground truth not found: {GROUND_TRUTH_PATH}"

    def test_corpus_has_samples(self, corpus_samples):
        assert len(corpus_samples) > 0, "No samples found in corpus"
        # Should have 8 platforms * 4 variants = 32 samples + 2 import libs per windows platform = 38
        assert len(corpus_samples) >= 32, f"Expected at least 32 samples, got {len(corpus_samples)}"

    def test_ground_truth_parsed(self, ground_truth):
        assert len(ground_truth.samples) > 0, "No ground truth entries parsed"
        # Should have entries for dynamic and static_app for each platform
        assert len(ground_truth.samples) >= 16, f"Expected at least 16 ground truth entries, got {len(ground_truth.samples)}"

    def test_samples_matched(self, matched_samples):
        assert len(matched_samples) > 0, "No samples matched to ground truth"
        # Should match at least dynamic and static_app for each platform
        assert len(matched_samples) >= 16, f"Expected at least 16 matched samples, got {len(matched_samples)}"


class TestRegressionMatrix:
    """Main regression tests - verify format/ISA/bits/ABI identification."""

    @pytest.mark.parametrize("sample,expected", [], ids=lambda x: x[0].filename if isinstance(x, tuple) else str(x))
    def test_sample_identification(self, sample, expected):
        """Test identification of a single sample against ground truth."""
        result = identify_file(sample.path)

        # Check format
        assert result['format'] == expected['format'], \
            f"{sample.filename}: format mismatch: got {result['format']}, expected {expected['format']}"

        # Check ISA
        assert result['isa'] == expected['isa'], \
            f"{sample.filename}: ISA mismatch: got {result['isa']}, expected {expected['isa']}"

        # Check bits
        assert result['bits'] == expected['bits'], \
            f"{sample.filename}: bits mismatch: got {result['bits']}, expected {expected['bits']}"

        # Check ABI
        assert result['abi'] == expected['abi'], \
            f"{sample.filename}: ABI mismatch: got {result['abi']}, expected {expected['abi']}"

        # Check confidence
        confidence = result.get('confidence', 0)
        assert confidence >= HIGH_CONFIDENCE_THRESHOLD, \
            f"{sample.filename}: confidence {confidence:.2%} below high threshold ({HIGH_CONFIDENCE_THRESHOLD:.0%})"

    def test_all_matched_samples(self, matched_samples):
        """Run identification on all matched samples."""
        failures = []
        for sample, expected in matched_samples:
            # Skip static libraries - they're AR archives, ground truth expects contained format
            if sample.variant.startswith("static"):
                continue
            try:
                result = identify_file(sample.path)

                # Check format
                if result['format'] != expected['format']:
                    failures.append(f"{sample.filename}: format={result['format']} != {expected['format']}")
                    continue

                # Check ISA
                if result['isa'] != expected['isa']:
                    failures.append(f"{sample.filename}: isa={result['isa']} != {expected['isa']}")
                    continue

                # Check bits
                if result['bits'] != expected['bits']:
                    failures.append(f"{sample.filename}: bits={result['bits']} != {expected['bits']}")
                    continue

                # Check ABI
                if result['abi'] != expected['abi']:
                    failures.append(f"{sample.filename}: abi={result['abi']} != {expected['abi']}")
                    continue

                # Check confidence
                confidence = result.get('confidence', 0)
                if confidence < HIGH_CONFIDENCE_THRESHOLD:
                    failures.append(f"{sample.filename}: confidence={confidence:.2%} < {HIGH_CONFIDENCE_THRESHOLD:.0%}")

            except Exception as e:
                failures.append(f"{sample.filename}: ERROR - {e}")

        assert not failures, f"Regression test failures:\n" + "\n".join(failures)


class TestPlatformSpecific:
    """Test specific platform expectations."""

    def test_linux_x64_dynamic(self):
        """Test Linux x64 dynamic executable."""
        sample_path = CORPUS_ROOT / "linux-x64-64-gcc" / "sysprobe-linux-x64-64-gcc-dynamic"
        result = identify_file(sample_path)
        assert result['format'] == 'ELF'
        assert result['isa'] == 'x86_64'
        assert result['bits'] == 64
        assert result['abi'] == 'linux'
        assert result['confidence'] >= HIGH_CONFIDENCE_THRESHOLD

    def test_linux_x86_dynamic(self):
        """Test Linux x86 dynamic executable."""
        sample_path = CORPUS_ROOT / "linux-x86-32-gcc" / "sysprobe-linux-x86-32-gcc-dynamic"
        result = identify_file(sample_path)
        assert result['format'] == 'ELF'
        assert result['isa'] == 'x86'
        assert result['bits'] == 32
        assert result['abi'] == 'linux'
        assert result['confidence'] >= HIGH_CONFIDENCE_THRESHOLD

    def test_linux_arm64_dynamic(self):
        """Test Linux ARM64 dynamic executable."""
        sample_path = CORPUS_ROOT / "linux-arm64-64-gcc" / "sysprobe-linux-arm64-64-gcc-dynamic"
        result = identify_file(sample_path)
        assert result['format'] == 'ELF'
        assert result['isa'] == 'aarch64'
        assert result['bits'] == 64
        assert result['abi'] == 'linux'
        assert result['confidence'] >= HIGH_CONFIDENCE_THRESHOLD

    def test_macos_x64_dynamic(self):
        """Test macOS x64 dynamic executable."""
        sample_path = CORPUS_ROOT / "macos-x64-64-clang" / "sysprobe-macos-x64-64-clang-dynamic"
        result = identify_file(sample_path)
        assert result['format'] == 'Mach-O'
        assert result['isa'] == 'x86_64'
        assert result['bits'] == 64
        assert result['abi'] == 'macos'
        assert result['confidence'] >= HIGH_CONFIDENCE_THRESHOLD

    def test_macos_arm64_dynamic(self):
        """Test macOS ARM64 dynamic executable."""
        sample_path = CORPUS_ROOT / "macos-arm64-64-clang" / "sysprobe-macos-arm64-64-clang-dynamic"
        result = identify_file(sample_path)
        assert result['format'] == 'Mach-O'
        assert result['isa'] == 'aarch64'
        assert result['bits'] == 64
        assert result['abi'] == 'macos'
        assert result['confidence'] >= HIGH_CONFIDENCE_THRESHOLD

    def test_windows_x64_dynamic(self):
        """Test Windows x64 dynamic executable."""
        sample_path = CORPUS_ROOT / "windows-x64-64-msvc" / "sysprobe-windows-x64-64-msvc-dynamic.exe"
        result = identify_file(sample_path)
        assert result['format'] == 'PE'
        assert result['isa'] == 'x86_64'
        assert result['bits'] == 64
        assert result['abi'] == 'windows'
        assert result['confidence'] >= HIGH_CONFIDENCE_THRESHOLD

    def test_windows_x86_dynamic(self):
        """Test Windows x86 dynamic executable."""
        sample_path = CORPUS_ROOT / "windows-x86-32-msvc" / "sysprobe-windows-x86-32-msvc-dynamic.exe"
        result = identify_file(sample_path)
        assert result['format'] == 'PE'
        assert result['isa'] == 'x86'
        assert result['bits'] == 32
        assert result['abi'] == 'windows'
        assert result['confidence'] >= HIGH_CONFIDENCE_THRESHOLD

    def test_windows_arm64_dynamic(self):
        """Test Windows ARM64 dynamic executable."""
        sample_path = CORPUS_ROOT / "windows-arm64-64-msvc" / "sysprobe-windows-arm64-64-msvc-dynamic.exe"
        result = identify_file(sample_path)
        assert result['format'] == 'PE'
        assert result['isa'] == 'aarch64'
        assert result['bits'] == 64
        assert result['abi'] == 'windows'
        assert result['confidence'] >= HIGH_CONFIDENCE_THRESHOLD


class TestFileTypeVariants:
    """Test different file type variants (shared, static, static_app)."""

    @pytest.mark.parametrize("platform,variant", [
        ("linux-x64-64-gcc", "shared"),
        ("linux-x64-64-gcc", "static"),
        ("linux-x64-64-gcc", "static_app"),
        ("linux-x86-32-gcc", "shared"),
        ("linux-x86-32-gcc", "static"),
        ("linux-x86-32-gcc", "static_app"),
        ("linux-arm64-64-gcc", "shared"),
        ("linux-arm64-64-gcc", "static"),
        ("linux-arm64-64-gcc", "static_app"),
        ("macos-x64-64-clang", "shared"),
        ("macos-x64-64-clang", "static"),
        ("macos-x64-64-clang", "static_app"),
        ("macos-arm64-64-clang", "shared"),
        ("macos-arm64-64-clang", "static"),
        ("macos-arm64-64-clang", "static_app"),
        ("windows-x64-64-msvc", "shared"),
        ("windows-x64-64-msvc", "static_app"),
        ("windows-x86-32-msvc", "shared"),
        ("windows-x86-32-msvc", "static_app"),
        ("windows-arm64-64-msvc", "shared"),
        ("windows-arm64-64-msvc", "static_app"),
    ])
    def test_variant_identification(self, platform, variant):
        """Test identification of shared/static/static_app variants."""
        # Determine extension
        if platform.startswith("windows"):
            ext = ".dll" if variant == "shared" else ".exe"
        elif platform.startswith("macos"):
            ext = ".dylib" if variant == "shared" else (".a" if variant == "static" else "")
        else:  # linux
            ext = ".so" if variant == "shared" else (".a" if variant == "static" else "")

        filename = f"sysprobe-{platform}-{variant}{ext}"
        sample_path = CORPUS_ROOT / platform / filename

        if not sample_path.exists():
            pytest.skip(f"Sample not found: {sample_path}")

        result = identify_file(sample_path)

        # Determine expected values
        # Static libraries (.a, .lib) are AR archives
        if variant == "static":
            expected_format = "AR"
        elif platform.startswith("linux"):
            expected_format = "ELF"
        elif platform.startswith("macos"):
            expected_format = "Mach-O"
        else:  # windows
            expected_format = "PE"

        if platform.startswith("linux"):
            expected_abi = "linux"
        elif platform.startswith("macos"):
            expected_abi = "macos"
        else:  # windows
            expected_abi = "windows"

        if "x64" in platform or "64-" in platform:
            if "arm64" in platform:
                expected_isa, expected_bits = "aarch64", 64
            else:
                expected_isa, expected_bits = "x86_64", 64
        else:  # x86
            expected_isa, expected_bits = "x86", 32

        assert result['format'] == expected_format, f"{filename}: format={result['format']} != {expected_format}"

        # For AR archives, check contained architectures
        if expected_format == "AR":
            assert 'architectures' in result, f"{filename}: AR archive missing architectures"
            assert len(result['architectures']) > 0, f"{filename}: AR archive has no members"
            # Check first member matches expected ISA/bits/abi
            arch_result = result['architectures'][0]['result']
            assert arch_result['isa'] == expected_isa, f"{filename}: member isa={arch_result['isa']} != {expected_isa}"
            assert arch_result['bits'] == expected_bits, f"{filename}: member bits={arch_result['bits']} != {expected_bits}"
            assert arch_result['abi'] == expected_abi, f"{filename}: member abi={arch_result['abi']} != {expected_abi}"
            # Confidence of contained architecture
            assert arch_result['confidence'] >= HIGH_CONFIDENCE_THRESHOLD, \
                f"{filename}: member confidence={arch_result['confidence']:.2%} < {HIGH_CONFIDENCE_THRESHOLD:.0%}"
        else:
            assert result['isa'] == expected_isa, f"{filename}: isa={result['isa']} != {expected_isa}"
            assert result['bits'] == expected_bits, f"{filename}: bits={result['bits']} != {expected_bits}"
            assert result['abi'] == expected_abi, f"{filename}: abi={result['abi']} != {expected_abi}"
            assert result['confidence'] >= HIGH_CONFIDENCE_THRESHOLD, \
                f"{filename}: confidence={result['confidence']:.2%} < {HIGH_CONFIDENCE_THRESHOLD:.0%}"


class TestImportLibraries:
    """Test import library detection."""

    def test_windows_x64_import_lib(self):
        """Test Windows x64 import library (.lib) detection."""
        sample_path = CORPUS_ROOT / "windows-x64-64-msvc" / "sysprobe-windows-x64-64-msvc-shared.lib"
        result = identify_file(sample_path)
        # Import libraries are AR archives containing COFF objects
        assert result['format'] == 'AR'
        assert len(result.get('architectures', [])) > 0

    def test_windows_x86_import_lib(self):
        """Test Windows x86 import library (.lib) detection."""
        sample_path = CORPUS_ROOT / "windows-x86-32-msvc" / "sysprobe-windows-x86-32-msvc-shared.lib"
        result = identify_file(sample_path)
        assert result['format'] == 'AR'
        assert len(result.get('architectures', [])) > 0

    def test_windows_arm64_import_lib(self):
        """Test Windows ARM64 import library (.lib) detection."""
        sample_path = CORPUS_ROOT / "windows-arm64-64-msvc" / "sysprobe-windows-arm64-64-msvc-shared.lib"
        result = identify_file(sample_path)
        assert result['format'] == 'AR'
        assert len(result.get('architectures', [])) > 0


class TestConfidenceDistribution:
    """Test confidence score distribution."""

    def test_correct_samples_high_confidence(self, matched_samples):
        """Verify correct samples have high confidence."""
        low_confidence = []
        for sample, expected in matched_samples:
            result = identify_file(sample.path)
            if result['format'] == expected['format'] and \
               result['isa'] == expected['isa'] and \
               result['bits'] == expected['bits'] and \
               result['abi'] == expected['abi']:
                if result['confidence'] < HIGH_CONFIDENCE_THRESHOLD:
                    low_confidence.append(f"{sample.filename}: {result['confidence']:.2%}")

        assert not low_confidence, f"Correct samples with low confidence:\n" + "\n".join(low_confidence)

    def test_unknown_samples_low_confidence(self):
        """Verify unknown/invalid samples get low confidence."""
        # Test with a text file
        text_file = CORPUS_ROOT / "sysprobe-v0.1.0-results.txt"
        result = identify_file(text_file)
        assert result['format'] == 'UNKNOWN'
        assert result['confidence'] < MEDIUM_CONFIDENCE_THRESHOLD


class TestEdgeCases:
    """Test edge cases and boundary conditions."""

    def test_elf_shared_library(self):
        """Test ELF shared library (.so) identification."""
        sample_path = CORPUS_ROOT / "linux-x64-64-gcc" / "sysprobe-linux-x64-64-gcc-shared.so"
        result = identify_file(sample_path)
        assert result['format'] == 'ELF'
        assert result['isa'] == 'x86_64'
        assert result['bits'] == 64
        assert result['abi'] == 'linux'
        assert result['filetype'] in ('shared-lib', 'executable')  # ET_DYN can be both
        assert result['confidence'] >= HIGH_CONFIDENCE_THRESHOLD

    def test_macho_dylib(self):
        """Test Mach-O dynamic library (.dylib) identification."""
        sample_path = CORPUS_ROOT / "macos-x64-64-clang" / "sysprobe-macos-x64-64-clang-shared.dylib"
        result = identify_file(sample_path)
        assert result['format'] == 'Mach-O'
        assert result['isa'] == 'x86_64'
        assert result['bits'] == 64
        assert result['abi'] == 'macos'
        assert result['confidence'] >= HIGH_CONFIDENCE_THRESHOLD

    def test_pe_dll(self):
        """Test PE DLL (.dll) identification."""
        sample_path = CORPUS_ROOT / "windows-x64-64-msvc" / "sysprobe-windows-x64-64-msvc-shared.dll"
        result = identify_file(sample_path)
        assert result['format'] == 'PE'
        assert result['isa'] == 'x86_64'
        assert result['bits'] == 64
        assert result['abi'] == 'windows'
        assert result['filetype'] == 'shared-lib'
        assert result['confidence'] >= HIGH_CONFIDENCE_THRESHOLD

    def test_ar_archive(self):
        """Test ar static library (.a/.lib) identification."""
        sample_path = CORPUS_ROOT / "linux-x64-64-gcc" / "sysprobe-linux-x64-64-gcc-static.a"
        result = identify_file(sample_path)
        assert result['format'] == 'AR'
        assert 'architectures' in result
        assert len(result['architectures']) > 0
        # At least one member should be identified
        for arch in result['architectures']:
            arch_result = arch['result']
            assert arch_result['format'] in ('ELF', 'COFF_OBJ')
            assert arch_result['confidence'] >= MEDIUM_CONFIDENCE_THRESHOLD


class TestEvidenceCollection:
    """Test that evidence is properly collected."""

    def test_evidence_present(self):
        """Test that evidence is collected for a known sample."""
        sample_path = CORPUS_ROOT / "linux-x64-64-gcc" / "sysprobe-linux-x64-64-gcc-dynamic"
        result = identify_file(sample_path)

        assert 'evidence' in result
        evidence = result['evidence']
        assert len(evidence) > 0, "No evidence collected"

        # Check for header_field evidence (most important)
        header_evidence = [e for e in evidence if e['type'] == 'header_field']
        assert len(header_evidence) > 0, "No header_field evidence"

        # Check for specific fields
        fields = {e['field'] for e in header_evidence}
        assert 'e_machine' in fields or 'Machine' in fields or 'cputype' in fields, \
            "Missing key header field evidence"


class TestWarnings:
    """Test warning generation."""

    def test_no_false_warnings_on_clean_samples(self, matched_samples):
        """Clean samples should not have spurious warnings."""
        unexpected_warnings = []
        for sample, expected in matched_samples:
            result = identify_file(sample.path)
            for warning in result.get('warnings', []):
                if warning not in ('fat-binary', 'ar-archive'):  # Expected for containers
                    unexpected_warnings.append(f"{sample.filename}: {warning}")

        assert not unexpected_warnings, f"Unexpected warnings:\n" + "\n".join(unexpected_warnings)


# Performance test
class TestPerformance:
    """Basic performance sanity checks."""

    def test_identification_speed(self, matched_samples):
        """Verify identification completes in reasonable time."""
        import time
        sample, _ = matched_samples[0]

        start = time.perf_counter()
        for _ in range(10):
            identify_file(sample.path)
        elapsed = time.perf_counter() - start

        # Should complete 10 identifications in under 1 second
        assert elapsed < 1.0, f"Identification too slow: {elapsed:.3f}s for 10 runs"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])