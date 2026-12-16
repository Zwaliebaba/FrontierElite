"""Convert an AmigaOS hunk executable into a pre-relocated big-endian 68k ELF for Ghidra.

    python Tools/HunkToElf.py Binary/Frontier Binary/Frontier.elf --labels Tools/FrontierLabels.txt

Every hunk is placed at 0x01000000 + (hunk << 20), so hunk 5 offset 0x2BB8C is address 0x0152BB8C,
and all RELOC32 entries are applied. Each hunk becomes one PT_LOAD segment and one section
(BSS as SHT_NOBITS, so Ghidra makes it uninitialized). Sections are also emitted, without bytes, for
the exec base vector at 0x4, the CIAs and the custom chips, with the register names as symbols.

Labels file, one per line ('#' starts a comment):
    H5:2bb8c FUNC   Main            a function
    H4:114   OBJECT Globals         data
    H1:0     LABEL  CopperList0     a plain label
    H6:1a    JMPTABLE A5            consecutive 'jmp abs.l' thunks: A5_<off> and A5Fn_<off>
    H8:4     BRATABLE Mod8          consecutive 4-byte 'bra.w' / 'rts' slots: Mod8_<n> and Mod8Fn_<n>
"""

import argparse
import struct
import sys

HUNK_HEADER, HUNK_CODE, HUNK_DATA, HUNK_BSS = 0x3F3, 0x3E9, 0x3EA, 0x3EB
HUNK_RELOC32, HUNK_SYMBOL, HUNK_DEBUG, HUNK_END = 0x3EC, 0x3F0, 0x3F1, 0x3F2
MEM_NAMES = ["any", "chip", "fast", "ext"]

BASE_ADDRESS = 0x01000000
HUNK_STRIDE_SHIFT = 20

CUSTOM_BASE = 0xDFF000
CUSTOM_REGS = {
    0x000: "BLTDDAT", 0x002: "DMACONR", 0x004: "VPOSR", 0x006: "VHPOSR", 0x008: "DSKDATR", 0x00A: "JOY0DAT",
    0x00C: "JOY1DAT", 0x00E: "CLXDAT", 0x010: "ADKCONR", 0x012: "POT0DAT", 0x014: "POT1DAT", 0x016: "POTGOR",
    0x018: "SERDATR", 0x01A: "DSKBYTR", 0x01C: "INTENAR", 0x01E: "INTREQR", 0x020: "DSKPT", 0x024: "DSKLEN",
    0x026: "DSKDAT", 0x028: "REFPTR", 0x02A: "VPOSW", 0x02C: "VHPOSW", 0x02E: "COPCON", 0x030: "SERDAT",
    0x032: "SERPER", 0x034: "POTGO", 0x036: "JOYTEST", 0x038: "STREQU", 0x03A: "STRVBL", 0x03C: "STRHOR",
    0x03E: "STRLONG", 0x040: "BLTCON0", 0x042: "BLTCON1", 0x044: "BLTAFWM", 0x046: "BLTALWM", 0x048: "BLTCPT",
    0x04C: "BLTBPT", 0x050: "BLTAPT", 0x054: "BLTDPT", 0x058: "BLTSIZE", 0x05A: "BLTCON0L", 0x05C: "BLTSIZV",
    0x05E: "BLTSIZH", 0x060: "BLTCMOD", 0x062: "BLTBMOD", 0x064: "BLTAMOD", 0x066: "BLTDMOD", 0x070: "BLTCDAT",
    0x072: "BLTBDAT", 0x074: "BLTADAT", 0x07C: "DENISEID", 0x07E: "DSKSYNC", 0x080: "COP1LC", 0x084: "COP2LC",
    0x088: "COPJMP1", 0x08A: "COPJMP2", 0x08C: "COPINS", 0x08E: "DIWSTRT", 0x090: "DIWSTOP", 0x092: "DDFSTRT",
    0x094: "DDFSTOP", 0x096: "DMACON", 0x098: "CLXCON", 0x09A: "INTENA", 0x09C: "INTREQ", 0x09E: "ADKCON",
    0x100: "BPLCON0", 0x102: "BPLCON1", 0x104: "BPLCON2", 0x106: "BPLCON3", 0x108: "BPL1MOD", 0x10A: "BPL2MOD",
    0x10C: "BPLCON4", 0x10E: "CLXCON2", 0x1C0: "HTOTAL", 0x1C2: "HSSTOP", 0x1C4: "HBSTRT", 0x1C6: "HBSTOP",
    0x1C8: "VTOTAL", 0x1CA: "VSSTOP", 0x1CC: "VBSTRT", 0x1CE: "VBSTOP", 0x1D0: "SPRHSTRT", 0x1D2: "SPRHSTOP",
    0x1D4: "BPLHSTRT", 0x1D6: "BPLHSTOP", 0x1D8: "HHPOSW", 0x1DA: "HHPOSR", 0x1DC: "BEAMCON0", 0x1DE: "HSSTRT",
    0x1E0: "VSSTRT", 0x1E2: "HCENTER", 0x1E4: "DIWHIGH", 0x1FC: "FMODE",
}
for _ch in range(4):
    for _off, _name in ((0x0, "LC"), (0x4, "LEN"), (0x6, "PER"), (0x8, "VOL"), (0xA, "DAT")):
        CUSTOM_REGS[0x0A0 + _ch * 0x10 + _off] = "AUD%d%s" % (_ch, _name)
for _i in range(8):
    CUSTOM_REGS[0x0E0 + _i * 4] = "BPL%dPT" % (_i + 1)
    CUSTOM_REGS[0x110 + _i * 2] = "BPL%dDAT" % (_i + 1)
    CUSTOM_REGS[0x120 + _i * 4] = "SPR%dPT" % _i
    for _off, _name in ((0, "POS"), (2, "CTL"), (4, "DATA"), (6, "DATB")):
        CUSTOM_REGS[0x140 + _i * 8 + _off] = "SPR%d%s" % (_i, _name)
for _i in range(32):
    CUSTOM_REGS[0x180 + _i * 2] = "COLOR%02d" % _i

CIA_REGS = ["PRA", "PRB", "DDRA", "DDRB", "TALO", "TAHI", "TBLO", "TBHI", "TODLOW", "TODMID", "TODHI", None, "SDR", "ICR",
            "CRA", "CRB"]


def ReadHunks(_data):
    """Returns a list of dicts: kind, memType, size, bytes (None for BSS), relocs [(offset, targetHunk)]."""
    pos = 0

    def U32():
        nonlocal pos
        value = struct.unpack_from(">I", _data, pos)[0]
        pos += 4
        return value

    if U32() != HUNK_HEADER:
        sys.exit("not an AmigaOS hunk executable")
    while True:
        nameLongs = U32()
        if nameLongs == 0:
            break
        pos += nameLongs * 4
    U32()
    first = U32()
    last = U32()
    hunks = []
    for _ in range(last - first + 1):
        sizeWord = U32()
        hunks.append({"memType": MEM_NAMES[sizeWord >> 30], "size": (sizeWord & 0x3FFFFFFF) * 4, "bytes": None, "relocs": []})

    index = 0
    while pos < len(_data) and index < len(hunks):
        kind = U32() & 0x3FFFFFFF
        hunk = hunks[index]
        if kind in (HUNK_CODE, HUNK_DATA):
            longs = U32()
            hunk["kind"] = "code" if kind == HUNK_CODE else "data"
            content = bytearray(_data[pos:pos + longs * 4])
            content += bytes(hunk["size"] - len(content))
            hunk["bytes"] = content
            pos += longs * 4
        elif kind == HUNK_BSS:
            U32()
            hunk["kind"] = "bss"
        elif kind == HUNK_RELOC32:
            while True:
                count = U32()
                if count == 0:
                    break
                target = U32()
                for _ in range(count):
                    hunk["relocs"].append((U32(), target))
        elif kind == HUNK_SYMBOL:
            while True:
                nameLongs = U32()
                if nameLongs == 0:
                    break
                pos += nameLongs * 4 + 4
        elif kind == HUNK_DEBUG:
            pos += U32() * 4
        elif kind == HUNK_END:
            index += 1
        else:
            sys.exit("unsupported hunk type 0x%x at file offset 0x%x" % (kind, pos - 4))
    return hunks


def HunkAddress(_hunk):
    return BASE_ADDRESS + (_hunk << HUNK_STRIDE_SHIFT)


def Relocate(_hunks):
    for hunk in _hunks:
        for offset, target in hunk["relocs"]:
            value = struct.unpack_from(">I", hunk["bytes"], offset)[0]
            struct.pack_into(">I", hunk["bytes"], offset, (value + HunkAddress(target)) & 0xFFFFFFFF)


def ParseLocation(_text):
    hunkText, offsetText = _text[1:].split(":")
    return int(hunkText), int(offsetText, 16)


def ReadLabels(_path, _hunks):
    """Returns a list of (address, size, type, name); type is FUNC, OBJECT or LABEL."""
    labels = []
    if _path is None:
        return labels
    for lineNumber, line in enumerate(open(_path, encoding="utf-8"), 1):
        line = line.split("#", 1)[0].split()
        if not line:
            continue
        hunkIndex, offset = ParseLocation(line[0])
        directive, name = line[1], line[2]
        content = _hunks[hunkIndex]["bytes"]
        address = HunkAddress(hunkIndex) + offset
        if directive in ("FUNC", "OBJECT", "LABEL"):
            labels.append((address, 0, directive, name))
        elif directive == "JMPTABLE":
            entry = offset
            while content[entry:entry + 2] == b"\x4e\xf9":
                tableOffset = entry - offset
                target = struct.unpack_from(">I", content, entry + 2)[0]
                labels.append((HunkAddress(hunkIndex) + entry, 6, "FUNC", "%s_%04X" % (name, tableOffset)))
                labels.append((target, 0, "FUNC", "%sFn_%04X" % (name, tableOffset)))
                entry += 6
        elif directive == "BRATABLE":
            slot = offset
            number = 0
            while True:
                word = content[slot:slot + 2]
                if word == b"\x60\x00":
                    displacement = struct.unpack_from(">h", content, slot + 2)[0]
                    labels.append((HunkAddress(hunkIndex) + slot, 4, "FUNC", "%s_%02d" % (name, number)))
                    labels.append((HunkAddress(hunkIndex) + slot + 2 + displacement, 0, "FUNC", "%sFn_%02d" % (name, number)))
                elif content[slot:slot + 4] != b"\x4e\x75\x00\x00":
                    break
                slot += 4
                number += 1
        else:
            sys.exit("%s:%d: unknown directive %s" % (_path, lineNumber, directive))
    return labels


def HardwareLabels():
    labels = [(0x4, 4, "OBJECT", "AbsExecBase")]
    for offset, name in CUSTOM_REGS.items():
        isPointer = name.endswith(("LC", "PT")) and name != "REFPTR"
        labels.append((CUSTOM_BASE + offset, 4 if isPointer else 2, "OBJECT", name))
    for base, prefix in ((0xBFE001, "CIAA_"), (0xBFD000, "CIAB_")):
        for index, name in enumerate(CIA_REGS):
            if name:
                labels.append((base + index * 0x100, 1, "OBJECT", prefix + name))
    return labels


class StringTable:
    def __init__(self):
        self.blob = bytearray(b"\0")
        self.offsets = {}

    def Add(self, _text):
        if _text not in self.offsets:
            self.offsets[_text] = len(self.blob)
            self.blob += _text.encode("ascii") + b"\0"
        return self.offsets[_text]


def WriteElf(_path, _hunks, _labels):
    SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_NOBITS = 1, 2, 3, 8
    SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 1, 2, 4
    PT_LOAD, PF_X, PF_W, PF_R = 1, 1, 2, 4
    STT_NOTYPE, STT_OBJECT, STT_FUNC, STT_SECTION = 0, 1, 2, 3
    STB_GLOBAL = 1

    shstr = StringTable()
    sections = [None]  # (name, type, flags, address, size, data)
    for index, hunk in enumerate(_hunks):
        name = "hunk%02d_%s_%s" % (index, hunk["kind"], hunk["memType"])
        if hunk["kind"] == "bss":
            sections.append((name, SHT_NOBITS, SHF_ALLOC | SHF_WRITE, HunkAddress(index), hunk["size"], b""))
        else:
            flags = SHF_ALLOC | SHF_WRITE | (SHF_EXECINSTR if hunk["kind"] == "code" else 0)
            sections.append((name, SHT_PROGBITS, flags, HunkAddress(index), hunk["size"], bytes(hunk["bytes"])))
    for name, address, size in (("exec_vectors", 0x0, 0x8), ("cia_b", 0xBFD000, 0x1000), ("cia_a", 0xBFE000, 0x1000),
                                ("custom_chips", CUSTOM_BASE, 0x200)):
        sections.append((name, SHT_NOBITS, SHF_ALLOC | SHF_WRITE, address, size, b""))

    def SectionIndexFor(_address):
        for index, section in enumerate(sections[1:], 1):
            if section[3] <= _address < section[3] + max(section[4], 1):
                return index
        return 0xFFF1  # SHN_ABS

    strtab = StringTable()
    symbols = [struct.pack(">IIIBBH", 0, 0, 0, 0, 0, 0)]
    seen = set()
    typeCodes = {"FUNC": STT_FUNC, "OBJECT": STT_OBJECT, "LABEL": STT_NOTYPE}
    for address, size, kind, name in sorted(_labels):
        if address in seen and kind == "FUNC" and name.find("Fn_") >= 0:
            continue  # a second table slot reaching an already-named target keeps the first name
        seen.add(address)
        symbols.append(struct.pack(">IIIBBH", strtab.Add(name), address, size, (STB_GLOBAL << 4) | typeCodes[kind], 0,
                                   SectionIndexFor(address)))

    symtabIndex = len(sections)
    sections.append((".symtab", SHT_SYMTAB, 0, 0, 0, b"".join(symbols)))
    sections.append((".strtab", SHT_STRTAB, 0, 0, 0, bytes(strtab.blob)))
    for section in sections[1:]:
        shstr.Add(section[0])
    shstr.Add(".shstrtab")
    sections.append((".shstrtab", SHT_STRTAB, 0, 0, 0, bytes(shstr.blob)))

    loadable = [(index, s) for index, s in enumerate(sections) if s and s[0].startswith("hunk")]
    elfHeaderSize, programHeaderSize, sectionHeaderSize = 52, 32, 40
    offset = elfHeaderSize + programHeaderSize * len(loadable)
    fileOffsets = {}
    body = bytearray()
    for index, section in enumerate(sections):
        if section is None or section[1] == SHT_NOBITS:
            continue
        while (offset + len(body)) % 4:
            body += b"\0"
        fileOffsets[index] = offset + len(body)
        body += section[5]
    while (offset + len(body)) % 4:
        body += b"\0"
    sectionHeaderOffset = offset + len(body)

    out = bytearray()
    entry = HunkAddress(0)
    out += b"\x7fELF" + bytes([1, 2, 1, 0]) + bytes(8)
    out += struct.pack(">HHIIIIIHHHHHH", 2, 4, 1, entry, elfHeaderSize, sectionHeaderOffset, 0, elfHeaderSize,
                       programHeaderSize, len(loadable), sectionHeaderSize, len(sections), len(sections) - 1)
    for index, section in loadable:
        isBss = section[1] == SHT_NOBITS
        flags = PF_R | PF_W | (PF_X if section[2] & SHF_EXECINSTR else 0)
        out += struct.pack(">IIIIIIII", PT_LOAD, 0 if isBss else fileOffsets[index], section[3], section[3],
                           0 if isBss else section[4], section[4], flags, 4)
    out += body
    out += bytes(sectionHeaderSize)
    for index, section in enumerate(sections[1:], 1):
        name, kind, flags, address, size, data = section
        link, info, entrySize, align = 0, 0, 0, 4
        if kind == SHT_SYMTAB:
            link, info, entrySize = symtabIndex + 1, 1, 16
        if kind != SHT_NOBITS:
            size = len(data)
        out += struct.pack(">IIIIIIIIII", shstr.Add(name), kind, flags, address, fileOffsets.get(index, 0), size, link, info,
                           align, entrySize)
    open(_path, "wb").write(out)
    return len(symbols) - 1


def Main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("input")
    parser.add_argument("output")
    parser.add_argument("--labels")
    parser.add_argument("--map", help="write a hunk/address map to this text file")
    args = parser.parse_args()

    hunks = ReadHunks(open(args.input, "rb").read())
    Relocate(hunks)
    labels = ReadLabels(args.labels, hunks) + HardwareLabels()
    symbolCount = WriteElf(args.output, hunks, labels)

    lines = ["Hunk  Kind  Memory  Address     End         Size     Relocs"]
    for index, hunk in enumerate(hunks):
        start = HunkAddress(index)
        lines.append("%4d  %-4s  %-6s  0x%08X  0x%08X  %7d  %6d" % (index, hunk["kind"], hunk["memType"], start, start + hunk["size"],
                                                                 hunk["size"], len(hunk["relocs"])))
    lines.append("")
    lines.append("Address of hunk N offset X = 0x%08X + (N << %d) + X" % (BASE_ADDRESS, HUNK_STRIDE_SHIFT))
    lines.append("Entry 0x%08X, %d symbols" % (HunkAddress(0), symbolCount))
    print("\n".join(lines))
    if args.map:
        open(args.map, "w", encoding="utf-8").write("\n".join(lines) + "\n")


if __name__ == "__main__":
    Main()
