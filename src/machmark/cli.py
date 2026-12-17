"""
Command-line interface for Machmark.
"""

from __future__ import annotations
import sys
import json
from pathlib import Path
from typing import List, Optional

import click

from machmark import identify_file, identify, format_json, explain_result
from machmark.probe import FormatType


@click.group()
@click.version_option(version="0.1.0", prog_name="machmark")
def cli():
    """Machmark - Static binary architecture and format identifier.

    "Read the machine mark, not the filename"
    """
    pass

@cli.command()
@click.argument('path', type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option('--json', 'output_json', is_flag=True, help='Output as JSON')
@click.option('--explain', is_flag=True, help='Show detailed explanation of identification')
@click.option('--raw-fields/--no-raw-fields', default=True, help='Include raw header fields in output')
@click.option('--evidence/--no-evidence', default=True, help='Include evidence details in output')
def identify(path: Path, output_json: bool, explain: bool, raw_fields: bool, evidence: bool):
    """Identify a binary file's architecture, format, and ABI."""
    from machmark.identify import IdentifyOptions
    try:
        options = IdentifyOptions(
            include_raw_fields=raw_fields,
            include_evidence=evidence,
        )
        result = identify_file(path, options)
    except Exception as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)

    if output_json:
        click.echo(format_json(result))
    elif explain:
        click.echo(explain_result(result))
    else:
        _print_concise_result(path, result)


# Alias: id -> identify
cli.add_command(identify, name="id")

@cli.command()
@click.argument('paths', nargs=-1, required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option('--json', 'output_json', is_flag=True, help='Output as JSON array')
@click.option('--fail-fast', is_flag=True, help='Stop on first error')
def batch(paths: List[Path], output_json: bool, fail_fast: bool):
    """Identify multiple binary files."""
    results = []
    errors = []

    for path in paths:
        try:
            result = identify_file(path)
            result['_path'] = str(path)
            results.append(result)
        except Exception as e:
            error = {'_path': str(path), 'error': str(e)}
            errors.append(error)
            if fail_fast:
                break

    if output_json:
        output = {'results': results, 'errors': errors}
        click.echo(format_json(output))
    else:
        for result in results:
            _print_concise_result(Path(result['_path']), result)
        for error in errors:
            click.echo(f"{error['_path']}: ERROR - {error['error']}", err=True)

    if errors and fail_fast:
        sys.exit(1)


@cli.command()
@click.argument('path', type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option('--offset', type=int, default=0, help='Offset to start probing')
def probe(path: Path, offset: int):
    """Probe file for format detection only (no full identification)."""
    from machmark.probe import probe_file, FormatType

    try:
        result = probe_file(path)
    except Exception as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)

    click.echo(f"File: {path}")
    click.echo(f"Format: {result.format.value}")
    click.echo(f"Offset: 0x{result.offset:x}")
    click.echo(f"Size: {result.size}")

    if result.warnings:
        click.echo(f"Warnings: {', '.join(result.warnings)}")

    if result.architectures:
        click.echo(f"\nArchitectures ({len(result.architectures)}):")
        for i, arch in enumerate(result.architectures):
            click.echo(f"  [{i}] Offset: 0x{arch.offset:x}, Size: {arch.size}, Format: {arch.format.value}")
            if arch.warnings:
                click.echo(f"      Warnings: {', '.join(arch.warnings)}")


@cli.command()
@click.argument('path', type=click.Path(exists=True, dir_okay=False, path_type=Path))
def header(path: Path):
    """Parse and display header information only."""
    from machmark.probe import probe_file
    from machmark.header import parse_header

    try:
        probe_result = probe_file(path)
        with open(path, 'rb') as f:
            data = f.read()
        header_info = parse_header(data, probe_result)
    except Exception as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)

    click.echo(f"File: {path}")
    click.echo(f"Format: {probe_result.format.value}")

    if hasattr(header_info, '__dict__'):
        for key, value in header_info.__dict__.items():
            if key != 'raw_fields':
                click.echo(f"  {key}: {value}")

    if hasattr(header_info, 'raw_fields') and header_info.raw_fields:
        click.echo("\nRaw fields:")
        for key, value in header_info.raw_fields.items():
            click.echo(f"  {key}: {value}")


@cli.command()
@click.argument('path', type=click.Path(exists=True, dir_okay=False, path_type=Path))
def evidence(path: Path):
    """Show evidence collected for identification."""
    from machmark.probe import probe_file
    from machmark.header import parse_header
    from machmark.evidence import collect_evidence

    try:
        probe_result = probe_file(path)
        with open(path, 'rb') as f:
            data = f.read()
        header_info = parse_header(data, probe_result)
        evidence_collection = collect_evidence(data, probe_result, header_info)
    except Exception as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)

    click.echo(f"File: {path}")
    click.echo(f"Format: {probe_result.format.value}")

    for etype in ['header_field', 'section_pattern', 'instruction_pattern',
                  'relocation_type', 'dynamic_link', 'heuristic']:
        ev_list = getattr(evidence_collection, etype)
        if ev_list:
            click.echo(f"\n{etype} ({len(ev_list)}):")
            for ev in ev_list:
                click.echo(f"  - {ev.field}: {ev.value} (weight: {ev.weight:.2f})")


def _print_concise_result(path: Path, result: dict):
    """Print concise identification result."""
    if 'architectures' in result:
        # Multi-arch
        click.echo(f"{path}: {result['format']} ({len(result['architectures'])} architectures)")
        for i, arch in enumerate(result['architectures']):
            r = arch['result']
            conf = r.get('confidence', 0)
            click.echo(f"  [{i}] {r.get('format', '?')} {r.get('isa', '?')} {r.get('bits', '?')}-bit {r.get('abi', '?')} "
                       f"conf={conf:.0%}")
            if r.get('warnings'):
                click.echo(f"       warnings: {', '.join(r['warnings'])}")
    else:
        # Single arch
        fmt = result.get('format', '?')
        isa = result.get('isa', '?')
        bits = result.get('bits', '?')
        abi = result.get('abi', '?')
        filetype = result.get('filetype', '?')
        conf = result.get('confidence', 0)
        level = _confidence_level(conf)

        click.echo(f"{path}: {fmt} {isa} {bits}-bit {abi} [{filetype}] "
                   f"confidence={conf:.0%} ({level})")

        if result.get('warnings'):
            click.echo(f"  warnings: {', '.join(result['warnings'])}")


def _confidence_level(confidence: float) -> str:
    if confidence >= 0.85:
        return "high"
    elif confidence >= 0.60:
        return "medium"
    return "low"


@cli.command()
def version():
    """Show version information."""
    click.echo("machmark 0.1.0")
    click.echo("Static binary architecture and format identifier")


def main():
    """Entry point for console script."""
    cli()


if __name__ == "__main__":
    main()