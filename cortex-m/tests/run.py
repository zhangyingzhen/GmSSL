#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run the original and trimmed Thumb-2 images on Unicorn Cortex-M4."""

import argparse
from collections import defaultdict
from functools import lru_cache
from io import BytesIO
from pathlib import Path
from random import Random
import re
from struct import unpack
import subprocess
import sys
import tarfile

import unicorn
from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_MCLASS, UC_MODE_THUMB
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_MSP, UC_ARM_REG_PC, UC_CPU_ARM_CORTEX_M4

from vectors import make_sm4_vectors, make_vectors

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from build import (OPTIMIZATIONS, OUTPUT, PORT, PORT_SOURCES, ROOT, STARTUP,
                   build, build_sm4_example, run, tool)

BASE = "24ae482701a7b124826c382fffc55c19f76d475d"
REFERENCE_FILES = ("sm3.c", "sm2_z256.c", "sm2_z256_table.c", "sm2_sign.c")
ORDER = int("fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123", 16)
GENERATOR = bytes.fromhex(
    "32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7"
    "bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0")
FLASH = 0x08000000
RAM = 0x20000000
RAM_SIZE = 128 * 1024


def export_reference(directory):
    files = [f"src/{name}" for name in REFERENCE_FILES]
    upstream = subprocess.check_output(["git", "-C", ROOT, "archive", "--format=tar",
                                        BASE, *files, "include/gmssl"])
    directory.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=BytesIO(upstream)) as archive:
        archive.extractall(directory, filter="data")


def generate_scalars(path):
    values = [0, 1, 2, 15, 16, 17, 63, 64, 65, ORDER - 1, ORDER, ORDER + 1,
              2**256 - 1]
    for bit in [31, 63, 64, 127, 128, 191, 192, 255]:
        values.extend([2**bit - 1, 2**bit, 2**bit + 1])
    rng = Random(20261208)
    values += [rng.getrandbits(256) for _ in range(32)]
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write("static const uint8_t scalar_inputs[][32] = {\n")
        for k in values:
            row = ", ".join(f"0x{byte:02x}" for byte in k.to_bytes(32, "big"))
            stream.write(f"\t{{{row}}},\n")
        stream.write("};\n")
    return values


def symbols(elf):
    result = {}
    for line in run(tool("nm"), "--format=posix", "--print-size", elf).splitlines():
        name, _, address, *size = line.split()
        result[name] = (int(address, 16), int(size[0], 16) if size else 0)
    return result


def static_stack(directory):
    # GCC VCG uses a path prefix for static functions, which are unique here.
    frames = {}
    callees = defaultdict(set)
    for path in directory.glob("*.ci"):
        data = path.read_text(encoding="utf-8")
        for name, size in re.findall(
                r'node: \{ title: "([^"]+)" label: "[^"]*\\n(\d+) bytes \(static\)"', data):
            frames[name.rsplit(":", 1)[-1]] = int(size)
        for source, dest in re.findall(r'sourcename: "([^"]+)" targetname: "([^"]+)"', data):
            callees[source.rsplit(":", 1)[-1]].add(dest.rsplit(":", 1)[-1])

    @lru_cache(maxsize=None)
    def deepest(name):
        count, path = max((deepest(callee) for callee in sorted(callees[name])),
                          default=(0, ()))
        return frames[name] + count, (name, *path)

    return deepest("main")


class Image:
    def __init__(self, elf):
        self.elf = elf
        self.symbols = symbols(elf)
        image = elf.with_suffix(".bin").read_bytes()
        self.cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        self.cpu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M4)
        self.cpu.mem_map(FLASH, (len(image) + 4095) & ~4095)
        self.cpu.mem_write(FLASH, image)
        self.cpu.mem_protect(FLASH, (len(image) + 4095) & ~4095,
                             unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
        self.cpu.mem_map(RAM, RAM_SIZE)
        self.stack_top, self.reset = unpack("<II", image[:8])
        self.stack_size = self.symbols["_stack_min"][0]
        self.stack_bottom = self.stack_top - self.stack_size
        self.cpu.mem_write(self.stack_bottom, b"\xa5" * self.stack_size)
        self.cpu.reg_write(UC_ARM_REG_MSP, self.stack_top)

    def read(self, name):
        addr, size = self.symbols[name]
        return bytes(self.cpu.mem_read(addr, size))

    def addr(self, name):
        return self.symbols[name][0]

    def start(self, begin, end):
        self.cpu.emu_start(begin | 1, end & ~1, timeout=30_000_000)
        if self.cpu.reg_read(UC_ARM_REG_PC) != end & ~1:
            raise RuntimeError(f"Emulator did not reach {end:#x}")

    def measure(self):
        verify = self.addr("gmssl_firmware_verify")
        self.start(self.reset, verify)
        return_to = self.cpu.reg_read(UC_ARM_REG_LR)
        instructions = 0

        def count(*_):
            nonlocal instructions
            instructions += 1

        # Count instructions from entry to return of the firmware verifier.
        hook = self.cpu.hook_add(UC_HOOK_CODE, count)
        self.start(verify, return_to)
        self.cpu.hook_del(hook)
        self.start(return_to, self.addr("boot_done"))
        self.check_result()
        stack = self.cpu.mem_read(self.stack_bottom, self.stack_size)
        watermark = len(stack.lstrip(b"\xa5"))
        return instructions, watermark

    def check_result(self):
        result = int.from_bytes(self.read("boot_result"), "little")
        if result:
            raise RuntimeError(f"{self.elf} returned {result} from main")

    def selftest(self):
        self.start(self.reset, self.addr("boot_done"))
        self.check_result()
        return int.from_bytes(self.read("tests_passed"), "little"), self.read("scalar_results")


def compare_points(scalars, actual, expected):
    if len(actual) != 65 * len(scalars) or len(actual) != len(expected):
        raise RuntimeError("Unexpected generator test output size")
    for i, k in enumerate(scalars):
        a = actual[65 * i:65 * (i + 1)]
        b = expected[65 * i:65 * (i + 1)]
        if a != b:
            raise RuntimeError(f"Different generator points for k={k:#x}")
        if k % ORDER == 0 and a != bytes(65):
            raise RuntimeError("Expected point at infinity")
        if k % ORDER == 1 and a != b"\x01" + GENERATOR:
            raise RuntimeError("Expected the affine generator G")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--out", type=Path, default=OUTPUT)
    parser.add_argument("--fixed", action="store_true", help="reuse the checked-in test vectors")
    args = parser.parse_args()
    out = args.out.resolve()
    test_out = out / "tests"
    test_out.mkdir(parents=True, exist_ok=True)
    upstream = test_out / "upstream"
    export_reference(upstream)
    scalars = generate_scalars(test_out / "scalar_inputs.h")
    if not args.fixed:
        make_vectors(args.openssl, test_out / "test_vectors.h")
        make_sm4_vectors(args.openssl, test_out / "sm4_vectors.h")
    fixtures = [PORT / "tests", test_out] if args.fixed else [test_out]
    print(f"Unicorn {unicorn.__version__}, Cortex-M4 Thumb-2, original GmSSL {BASE}",
          flush=True)

    for optimization in OPTIMIZATIONS:
        minimal = build(out / optimization, optimization, "verify",
                        [*PORT_SOURCES, *STARTUP, PORT / "example/main.c"],
                        [PORT / "include", PORT / "tests"])
        release = Image(minimal)
        if "sm2_z256_pre_comp" in release.symbols:
            raise RuntimeError("Generator table unexpectedly linked into the port")
        instructions, watermark = release.measure()
        stack_bound, stack_path = static_stack(minimal.parent)
        if not 0 < watermark <= stack_bound <= release.stack_size:
            raise RuntimeError("Measured or estimated stack use outside the expected range")

        selftest = PORT / "tests/selftest.c"
        port_elf = build(test_out / optimization / "port", optimization, "selftest",
                         [*PORT_SOURCES, *STARTUP, selftest],
                         [PORT / "include", PORT / "src", *fixtures])
        ref_elf = build(test_out / optimization / "original", optimization, "selftest",
                        [*(upstream / "src" / name for name in REFERENCE_FILES),
                         PORT / "src/firmware_verify.c", *STARTUP, selftest,
                         PORT / "tests/reference_verify.c"],
                        [upstream / "include", PORT / "include", *fixtures],
                        ["-DUPSTREAM_REFERENCE", "-DDEBUG=0", "-DENABLE_SMALL_FOOTPRINT=1",
                         "-Wno-array-parameter", "-Wno-unused-variable"], reference=True)
        original = Image(ref_elf)
        port_count, port_points = Image(port_elf).selftest()
        ref_count, ref_points = original.selftest()
        if port_count != ref_count:
            raise RuntimeError(f"Different test counts: port {port_count}, original {ref_count}")
        compare_points(scalars, port_points, ref_points)
        print(f"-{optimization}: minimal image PASS, {instructions:,} dynamic instructions, "
              f"{watermark:,} B emulator stack watermark")
        print(f"-{optimization}: GCC static stack estimate {stack_bound:,} B: "
              + " -> ".join(stack_path))
        print(f"-{optimization}: {port_count - len(scalars)} SM3/verify checks PASS in both, "
              f"all {len(scalars)} generator outputs match")
        print(f"-{optimization}: original generator table "
              f"{original.symbols['sm2_z256_pre_comp'][1]:,} B", flush=True)

        # 组合镜像依次执行固件验签和 SM4 测试，通过同一个 boot_result 返回结果。
        combined_elf = build_sm4_example(test_out / optimization / "sm4", optimization, fixtures)
        combined = Image(combined_elf)
        combined.start(combined.reset, combined.addr("boot_done"))
        combined.check_result()
        if run(tool("nm"), "-u", combined_elf).strip():
            raise RuntimeError(f"Unresolved symbols in {combined_elf}")
        print(f"-{optimization}: SM4 block, CBC and CTR checks PASS in combined image, "
              f"BIN {combined_elf.with_suffix('.bin').stat().st_size:,} B", flush=True)


if __name__ == "__main__":
    main()
