#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the standalone Thumb-2 image at -Os and -O2."""

import argparse
import os
from pathlib import Path
import subprocess

PORT = Path(__file__).resolve().parent
ROOT = PORT.parent
OUTPUT = ROOT / "build-cortex-m"
CPU_FLAGS = ["-mcpu=cortex-m4", "-mthumb", "-mfloat-abi=soft"]
PORT_SOURCES = [PORT / "src" / name for name in
                ("sm3.c", "sm2_z256.c", "sm2_sign.c", "firmware_verify.c")]
STARTUP = [PORT / "example/startup.S", PORT / "example/memory.c"]
OPTIMIZATIONS = ("Os", "O2")


def run(*command):
    return subprocess.check_output(command, text=True, encoding="utf-8", errors="replace")


def tool(name):
    return os.environ.get("CROSS_COMPILE", "arm-none-eabi-") + name


def build(directory, optimization, name, sources, includes, extra_flags=(),
          reference=False):
    directory.mkdir(parents=True, exist_ok=True)
    objects = []
    for source in sources:
        obj = directory / (source.stem + ".o")
        flags = [*CPU_FLAGS, f"-{optimization}", "-ffreestanding",
                 "-ffunction-sections", "-fdata-sections"]
        if source.suffix == ".c":
            flags += ["-std=c11", "-Wall", "-Wextra", "-Werror", "-fstack-usage",
                      "-fcallgraph-info=su"]
        run(tool("gcc"), *flags, *extra_flags, *(f"-I{i}" for i in includes),
            "-c", source, "-o", obj)
        objects.append(obj)
    elf = directory / f"{name}.elf"
    script = PORT / "example/stm32f4.ld"
    region = ["-Wl,--defsym=reference_flash_bytes=262144"] if reference else []
    run(tool("gcc"), *CPU_FLAGS, "-nostdlib", *region,
        f"-Wl,--gc-sections,-Map={elf.with_suffix('.map')}",
        "-T", script, *objects, "-lgcc", "-o", elf)
    run(tool("objcopy"), "-O", "binary", elf, elf.with_suffix(".bin"))
    run(tool("objcopy"), "-O", "ihex", elf, elf.with_suffix(".hex"))
    return elf


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUTPUT)
    args = parser.parse_args()
    print(run(tool("gcc"), "--version").splitlines()[0])
    for optimization in OPTIMIZATIONS:
        elf = build(args.out.resolve() / optimization, optimization, "verify",
                    [*PORT_SOURCES, *STARTUP, PORT / "example/main.c"],
                    [PORT / "include", PORT / "tests"])
        sections = run(tool("size"), "-A", "-d", elf)
        symbols = run(tool("nm"), "-S", "--size-sort", "--radix=d", elf)
        largest = "\n".join(reversed(symbols.splitlines()[-10:]))
        if run(tool("nm"), "-u", elf).strip():
            raise RuntimeError(f"Unresolved symbols in {elf}")
        bin_size = elf.with_suffix(".bin").stat().st_size
        if bin_size > 64 * 1024:
            raise RuntimeError(f"{elf} exceeds 64 KiB Flash")
        report = (f"{sections.rstrip()}\nBIN: {bin_size} bytes\n"
                  f"10 largest ELF symbols (decimal address and size)\n{largest}\n")
        elf.with_suffix(".size.txt").write_text(report, encoding="utf-8")
        print(report)


if __name__ == "__main__":
    main()
