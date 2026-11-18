"""Summary of Mach-O files (fat or thin): per slice CPU, minimum macOS, linked libraries, rpaths, signature,
and whether the 1C Native API entry points are exported. Usage: python -I macho_info.py <file.dylib> [...]"""
import struct
import sys

CPU = {0x01000007: "x86_64", 0x0100000C: "arm64", 7: "i386"}
LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_RPATH = 0xC, 0x80000018, 0x8000001C
LC_VERSION_MIN_MACOSX, LC_BUILD_VERSION, LC_CODE_SIGNATURE = 0x24, 0x32, 0x1D
LC_SYMTAB, LC_DYLD_INFO_ONLY, LC_DYLD_EXPORTS_TRIE = 0x2, 0x80000022, 0x80000033
ENTRY_POINTS = ("GetClassNames", "GetClassObject", "DestroyObject", "SetPlatformCapabilities")


def version(v):
    return f"{v >> 16}.{(v >> 8) & 0xFF}.{v & 0xFF}"


def cstr(data, offset):
    return data[offset:data.index(b"\0", offset)].decode()


def thin(data, base):
    magic, cputype, _, _, ncmds, _, _ = struct.unpack_from("<7I", data, base)
    if magic != 0xFEEDFACF:
        return {"error": f"magic {magic:#x}"}
    info = {"cpu": CPU.get(cputype, hex(cputype)), "libs": [], "weak": [], "rpath": [], "minos": None,
            "signed": False, "exports": set()}
    off = base + 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<2I", data, off)
        if cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB):
            name = cstr(data, off + struct.unpack_from("<I", data, off + 8)[0])
            (info["weak"] if cmd == LC_LOAD_WEAK_DYLIB else info["libs"]).append(name)
        elif cmd == LC_RPATH:
            info["rpath"].append(cstr(data, off + struct.unpack_from("<I", data, off + 8)[0]))
        elif cmd == LC_VERSION_MIN_MACOSX:
            info["minos"] = version(struct.unpack_from("<I", data, off + 8)[0])
        elif cmd == LC_BUILD_VERSION:
            info["minos"] = version(struct.unpack_from("<I", data, off + 12)[0])
        elif cmd == LC_CODE_SIGNATURE:
            info["signed"] = True
        elif cmd == LC_SYMTAB:
            symoff, nsyms, stroff, _ = struct.unpack_from("<4I", data, off + 8)
            for i in range(nsyms):
                strx, ntype, nsect, _, _ = struct.unpack_from("<IBBHQ", data, base + symoff + 16 * i)
                if ntype & 0x01 and ntype & 0x0E == 0x0E:  # external and defined in a section
                    info["exports"].add(cstr(data, base + stroff + strx).lstrip("_"))
        off += size
    info["exports"] = [e for e in ENTRY_POINTS if e in info["exports"]]
    return info


def slices(data):
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic == 0xCAFEBABE:
        count = struct.unpack_from(">I", data, 4)[0]
        for i in range(count):
            _, _, offset, _, _ = struct.unpack_from(">5I", data, 8 + 20 * i)
            yield offset
    else:
        yield 0


for path in sys.argv[1:]:
    with open(path, "rb") as f:
        data = f.read()
    print(path)
    for base in slices(data):
        s = thin(data, base)
        print(f"  {s.get('cpu')}: minos {s.get('minos')}, signed {s.get('signed')}, "
              f"Native API {len(s.get('exports', []))}/4")
        for lib in s.get("libs", []):
            print(f"    {lib}")
        for lib in s.get("weak", []):
            print(f"    (weak) {lib}")
        for r in s.get("rpath", []):
            print(f"    rpath {r}")
