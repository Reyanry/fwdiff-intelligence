"""
Basic ELF binary metadata analysis.
"""

import struct
from pathlib import Path


ELF_TYPES = {
    1: "relocatable",
    2: "executable",
    3: "shared object",
    4: "core",
}

ELF_MACHINES = {
    3: "x86",
    40: "ARM",
    62: "x86-64",
    183: "AArch64",
    243: "RISC-V",
}


def analyze_binary(file_path: Path) -> dict:
    """Read basic metadata from an ELF binary."""

    file_path = Path(file_path)

    if not file_path.exists():
        raise FileNotFoundError(f"File does not exist: {file_path}")

    if not file_path.is_file():
        raise ValueError(f"Not a regular file: {file_path}")

    data = file_path.read_bytes()

    if len(data) < 20 or data[:4] != b"\x7fELF":
        raise ValueError(f"Not a valid ELF file: {file_path}")

    elf_class = data[4]
    byte_order = data[5]

    if elf_class not in (1, 2):
        raise ValueError("Unsupported ELF class.")

    if byte_order not in (1, 2):
        raise ValueError("Unsupported ELF byte order.")

    endian = "<" if byte_order == 1 else ">"
    binary_class = "32-bit" if elf_class == 1 else "64-bit"
    byte_order_name = "little-endian" if byte_order == 1 else "big-endian"

    elf_type, machine = struct.unpack_from(endian + "HH", data, 16)

    return {
        "format": "ELF",
        "class": binary_class,
        "byte_order": byte_order_name,
        "type": ELF_TYPES.get(elf_type, f"unknown ({elf_type})"),
        "machine": ELF_MACHINES.get(machine, f"unknown ({machine})"),
        "machine_id": machine,
    }
