"""Unified byte-reading utilities for Machmark."""

from __future__ import annotations
import struct
from typing import Optional


def read_u16(data: bytes, offset: int, endian: str = '<') -> int:
    """Read unsigned 16-bit integer."""
    return struct.unpack(f'{endian}H', data[offset:offset+2])[0]


def read_u32(data: bytes, offset: int, endian: str = '<') -> int:
    """Read unsigned 32-bit integer."""
    return struct.unpack(f'{endian}I', data[offset:offset+4])[0]


def read_u64(data: bytes, offset: int, endian: str = '<') -> int:
    """Read unsigned 64-bit integer."""
    return struct.unpack(f'{endian}Q', data[offset:offset+8])[0]


def read_i16(data: bytes, offset: int, endian: str = '<') -> int:
    """Read signed 16-bit integer."""
    return struct.unpack(f'{endian}h', data[offset:offset+2])[0]


def read_i32(data: bytes, offset: int, endian: str = '<') -> int:
    """Read signed 32-bit integer."""
    return struct.unpack(f'{endian}i', data[offset:offset+4])[0]


def safe_read(data: bytes, offset: int, size: int) -> Optional[bytes]:
    """Safely read bytes, returning None if out of bounds."""
    if offset + size <= len(data):
        return data[offset:offset+size]
    return None
