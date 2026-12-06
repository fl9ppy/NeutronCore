"""Dependency-free, bounded metadata inspection for PE executables.

This inventories an executable for a profile review. It does not claim to find
vulnerabilities or prove that a binary is safe.
"""

from __future__ import annotations

import hashlib
import json
import mmap
import re
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any


MACHINE_NAMES = {
    0x014C: "x86",
    0x8664: "x86_64",
    0x01C0: "arm",
    0x01C4: "armv7",
    0xAA64: "arm64",
}
SUBSYSTEM_NAMES = {
    1: "native",
    2: "windows_gui",
    3: "windows_console",
    7: "posix_console",
    9: "windows_ce_gui",
}


class PEFormatError(ValueError):
    pass


def _unpack(fmt: str, data: mmap.mmap, offset: int) -> tuple[Any, ...]:
    size = struct.calcsize(fmt)
    if offset < 0 or offset + size > len(data):
        raise PEFormatError("truncated executable header")
    return struct.unpack_from(fmt, data, offset)


def _cstring(data: mmap.mmap, offset: int, limit: int = 4096) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = min(len(data), offset + limit)
    terminator = data.find(b"\0", offset, end)
    if terminator < 0:
        terminator = end
    return bytes(data[offset:terminator]).decode("ascii", errors="replace")


def inspect_binary(path: str | Path) -> dict[str, Any]:
    binary = Path(path)
    digest = hashlib.sha256()
    with binary.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    result: dict[str, Any] = {
        "path": str(binary.resolve()),
        "name": binary.name,
        "size_bytes": binary.stat().st_size,
        "sha256": digest.hexdigest(),
        "format": "unknown",
        "imports": [],
        "inspection_notes": [
            "Static metadata is inventory evidence, not proof of vulnerability or safety.",
            "Imported APIs may be resolved dynamically and will not all appear here.",
        ],
    }

    if result["size_bytes"] == 0:
        raise PEFormatError("executable is empty")

    with binary.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
        if data[:2] != b"MZ":
            if data[:4] == b"\x7fELF":
                result["format"] = "ELF"
                readelf = shutil.which("readelf")
                if readelf:
                    try:
                        header = subprocess.run([readelf, "-hW", str(binary)], capture_output=True,
                                                text=True, timeout=10, check=False).stdout
                        machine = re.search(r"^\s*Machine:\s*(.+)$", header, re.M)
                        elf_class = re.search(r"^\s*Class:\s*(.+)$", header, re.M)
                        if machine:
                            result["architecture"] = machine.group(1).strip()
                        if elf_class:
                            result["elf_class"] = elf_class.group(1).strip()
                        symbols = subprocess.run([readelf, "--dyn-syms", "--wide", str(binary)],
                                                 capture_output=True, text=True, timeout=15, check=False).stdout
                        imported = []
                        for line in symbols.splitlines():
                            fields = line.split()
                            if len(fields) >= 8 and fields[6] == "UND":
                                symbol = fields[7].split("@", 1)[0]
                                if symbol and symbol != "_init":
                                    imported.append(symbol)
                        result["imports"] = [{"dll": "ELF_DYNAMIC_SYMBOLS", "symbols": sorted(set(imported))}]
                    except (OSError, subprocess.TimeoutExpired):
                        result["inspection_notes"].append("ELF header or dynamic-symbol inspection failed.")
                else:
                    result["inspection_notes"].append("readelf unavailable; ELF import inspection was skipped.")
            return result

        result["format"] = "PE"
        pe_offset = _unpack("<I", data, 0x3C)[0]
        if bytes(data[pe_offset:pe_offset + 4]) != b"PE\0\0":
            raise PEFormatError("MZ header has no PE signature")
        coff_offset = pe_offset + 4
        machine, section_count, _, _, _, optional_size, _ = _unpack("<HHIIIHH", data, coff_offset)
        optional_offset = coff_offset + 20
        optional_magic = _unpack("<H", data, optional_offset)[0]
        if optional_magic == 0x10B:
            directory_offset = optional_offset + 96
            thunk_width = 4
            ordinal_mask = 0x80000000
            image_base = _unpack("<I", data, optional_offset + 28)[0]
        elif optional_magic == 0x20B:
            directory_offset = optional_offset + 112
            thunk_width = 8
            ordinal_mask = 0x8000000000000000
            image_base = _unpack("<Q", data, optional_offset + 24)[0]
        else:
            raise PEFormatError(f"unsupported PE optional-header magic 0x{optional_magic:04x}")

        if directory_offset + 16 > optional_offset + optional_size:
            result["inspection_notes"].append("Optional header has no complete import-directory entry.")
            return result

        entry_point = _unpack("<I", data, optional_offset + 16)[0]
        subsystem = _unpack("<H", data, optional_offset + 68)[0]
        result.update({
            "architecture": MACHINE_NAMES.get(machine, f"unknown_0x{machine:04x}"),
            "machine": f"0x{machine:04x}",
            "image_base": image_base,
            "entry_point_rva": entry_point,
            "subsystem": SUBSYSTEM_NAMES.get(subsystem, f"unknown_{subsystem}"),
            "section_count": section_count,
        })

        sections = []
        section_offset = optional_offset + optional_size
        for index in range(min(section_count, 96)):
            off = section_offset + index * 40
            if off + 40 > len(data):
                raise PEFormatError("truncated PE section table")
            name = bytes(data[off:off + 8]).split(b"\0", 1)[0].decode("ascii", "replace")
            virtual_size, virtual_address, raw_size, raw_offset = _unpack("<IIII", data, off + 8)
            sections.append((virtual_address, max(virtual_size, raw_size), raw_offset, raw_size, name))

        def rva_to_offset(rva: int) -> int | None:
            for virtual_address, span, raw_offset, raw_size, _ in sections:
                if virtual_address <= rva < virtual_address + span:
                    delta = rva - virtual_address
                    if delta < raw_size and raw_offset + delta < len(data):
                        return raw_offset + delta
                    return None
            return None

        # IMAGE_DIRECTORY_ENTRY_IMPORT is data-directory index 1.
        import_rva = _unpack("<I", data, directory_offset + 8)[0]
        if not import_rva:
            return result
        descriptor_offset = rva_to_offset(import_rva)
        if descriptor_offset is None:
            result["inspection_notes"].append("Import table RVA could not be mapped to file data.")
            return result

        imports: list[dict[str, Any]] = []
        for descriptor_index in range(512):
            off = descriptor_offset + descriptor_index * 20
            if off + 20 > len(data):
                break
            original_thunk, _, _, name_rva, first_thunk = _unpack("<IIIII", data, off)
            if not any((original_thunk, name_rva, first_thunk)):
                break
            name_offset = rva_to_offset(name_rva)
            dll_name = _cstring(data, name_offset) if name_offset is not None else "<unmapped>"
            thunk_rva = original_thunk or first_thunk
            thunk_offset = rva_to_offset(thunk_rva)
            symbols: list[str] = []
            if thunk_offset is not None:
                for thunk_index in range(4096):
                    item_offset = thunk_offset + thunk_index * thunk_width
                    if item_offset + thunk_width > len(data):
                        break
                    value = int.from_bytes(data[item_offset:item_offset + thunk_width], "little")
                    if value == 0:
                        break
                    if value & ordinal_mask:
                        symbols.append(f"ordinal:{value & 0xFFFF}")
                        continue
                    symbol_offset = rva_to_offset(value)
                    if symbol_offset is None or symbol_offset + 2 >= len(data):
                        symbols.append("<unmapped>")
                        continue
                    symbols.append(_cstring(data, symbol_offset + 2, limit=512))
            imports.append({"dll": dll_name, "symbols": symbols})
        result["imports"] = imports
        return result


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Inspect PE metadata and imported APIs.")
    parser.add_argument("binary", help="Path to a PE executable or ELF binary")
    parser.add_argument("--output", "-o", help="Write the JSON inventory to this path")
    args = parser.parse_args()
    try:
        report = inspect_binary(args.binary)
    except (OSError, PEFormatError) as exc:
        parser.error(str(exc))
    encoded = json.dumps(report, indent=2) + "\n"
    if args.output:
        Path(args.output).write_text(encoded, encoding="utf-8")
    else:
        print(encoded, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
