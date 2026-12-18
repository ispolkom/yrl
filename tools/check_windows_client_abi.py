#!/usr/bin/env python3
"""Check the tracked Windows bridge header against Rust and WPF names.

This is a source consistency check for the intentionally narrow preview API,
not an ABI stability promise or a substitute for checking a packaged PE.
"""
import argparse
from pathlib import Path
import re
import sys

RUST_TYPES = {
    "i32": "int32_t",
    "i64": "int64_t",
    "usize": "size_t",
    "u16": "uint16_t",
    "*mut u8": "uint8_t *",
    "*const u8": "const uint8_t *",
    "*mut c_char": "char *",
    "*const c_char": "const char *",
    "*mut u64": "uint64_t *",
}


def spaced(text):
    return " ".join(text.split())


def comma_args(text):
    return [part.strip() for part in text.split(",") if part.strip()]


def unique(entries, label):
    result = {}
    for name, signature in entries:
        if name in result:
            raise ValueError(f"{label}: duplicate declaration of {name}")
        result[name] = signature
    if not result:
        raise ValueError(f"{label}: no declarations found")
    return result


def rust_exports(source):
    def signature(params, returns):
        types = [item.split(":", 1)[1] for item in comma_args(params)]
        return (RUST_TYPES[returns] if returns else "void",
                tuple(RUST_TYPES[spaced(item)] for item in types))

    return unique(((name, signature(params, returns)) for name, params, returns in
                   re.findall(r'pub (?:unsafe )?extern "C" fn (yrl_win_\w+)\s*\(([^)]*)\)\s*(?:->\s*(\w+))?\s*\{', source)),
                  "Rust")


def header_declarations(source):
    source = re.sub(r"/\*.*?\*/|//[^\n]*", "", source, flags=re.S)

    def args(params):
        return tuple(spaced(re.sub(r"\b\w+$", "", p)) for p in comma_args(params))

    return unique(((name, (returns, args(params))) for returns, name, params in
                   re.findall(r"^\s*(int32_t|int64_t|void)\s+(yrl_win_\w+)\s*\(([^)]*)\)\s*;", source, re.M)),
                  "header")


def managed_imports(source):
    return unique(((name, "cdecl") for name in re.findall(
        r'\[DllImport\("yrl_windows\.dll",\s*EntryPoint\s*=\s*"(yrl_win_\w+)",\s*CallingConvention\s*=\s*CallingConvention\.Cdecl\s*\)\]', source)), "WPF")


def differences(rust, header, managed):
    messages = []
    for label, inputs in (("header", header), ("WPF", managed)):
        for name in sorted(rust.keys() - inputs.keys()):
            messages.append(f"{label}: missing {name}")
        for name in sorted(inputs.keys() - rust.keys()):
            messages.append(f"{label}: unknown {name}")
    for name in sorted(rust.keys() & header.keys()):
        if rust[name] != header[name]:
            messages.append(f"header: signature mismatch for {name}: {header[name]} != {rust[name]}")
    return messages


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    root = parser.parse_args().root
    read = lambda rel: (root / rel).read_text(encoding="utf-8")
    rust_root = root / "crates/yrl_windows/src"
    try:
        rust = rust_exports("\n".join(p.read_text(encoding="utf-8") for p in sorted(rust_root.glob("*.rs"))))
        header = header_declarations(read("crates/yrl_windows/include/yrl_windows.h"))
        managed = managed_imports(read("windows/Yrl.Client/Native.cs"))
        found = differences(rust, header, managed)
    except (OSError, ValueError, KeyError, IndexError) as error:
        print(f"Windows ABI check: {error}", file=sys.stderr)
        return 1
    if found:
        for error in found:
            print(error, file=sys.stderr)
        return 1
    print(f"Windows source ABI: {len(rust)} Rust exports, matching C signatures and WPF cdecl names")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
