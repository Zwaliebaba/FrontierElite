# Apply Tools/FrontierLabels.txt to the open Frontier.elf program in Ghidra (PyGhidra).
# Uses HunkToElf.py's parser, so the labels file stays the single source for both the ELF and an existing project.
# Idempotent. A hand-chosen name replaces a default (FUN_) or table-generated (A5Fn_xxxx, ModxxFn_nn) function name, and
# the generated name is kept as a secondary label so the A5 offset or module slot stays searchable.
# @category Frontier

import os
import re
import sys

from ghidra.program.model.symbol import SourceType

TOOLS = r"C:\Users\zwali\source\FrontierElite\Tools"
A5_BASE = 0x0160001A  # hunk 6 + $1A, set by Main
A6_BASE = 0x01400114  # hunk 4 + $114 (Globals), set by Main
MODEL_TABLE = 0x01500004  # DefaultModelTable: long offsets from the table start
MODEL_COUNT = 290
HOTSPOT_TABLES = (0x0152B77E, 0x01903168)  # DefaultHotspots, Options_Hotspots
ROOT = os.path.dirname(TOOLS)
sys.path.insert(0, TOOLS)
import HunkToElf  # noqa: E402

hunks = HunkToElf.ReadHunks(open(os.path.join(ROOT, "Binary", "Frontier"), "rb").read())
HunkToElf.Relocate(hunks)
labels = HunkToElf.ReadLabels(os.path.join(TOOLS, "FrontierLabels.txt"), hunks)

program = currentProgram
symbols = program.getSymbolTable()
functions = program.getFunctionManager()
space = program.getAddressFactory().getDefaultAddressSpace()
GENERATED = re.compile(r"^(A5|Mod[0-9A-F]{2})(Fn)?_[0-9A-F]+$")
DEFAULT = re.compile(r"^(FUN|LAB|DAT|PTR|thunk_FUN)_")


def AddSecondary(_at, _name):
    if _name not in [s.getName() for s in symbols.getSymbols(_at)]:
        symbols.createLabel(_at, _name, SourceType.USER_DEFINED)
        return 1
    return 0


created = renamed = newFunctions = 0
tx = program.startTransaction("Apply FrontierLabels.txt")
try:
    for address, size, kind, name in labels:
        at = space.getAddress(address)
        if kind == "FUNC":
            function = functions.getFunctionAt(at)
            if function is None:
                function = createFunction(at, name)
                newFunctions += 1 if function else 0
                if function is not None:
                    continue
            if function is not None:
                current = function.getName()
                if current == name:
                    continue
                replace = DEFAULT.match(current) or (GENERATED.match(current) and not GENERATED.match(name))
                if replace:
                    function.setName(name, SourceType.USER_DEFINED)
                    renamed += 1
                    if GENERATED.match(current):
                        created += AddSecondary(at, current)
                else:
                    created += AddSecondary(at, name)
                continue
        existing = [s.getName() for s in symbols.getSymbols(at)]
        if name not in existing:
            label = symbols.createLabel(at, name, SourceType.USER_DEFINED)
            if not GENERATED.match(name):
                label.setPrimary()
            created += 1
    for block in program.getMemory().getBlocks():
        if block.getName() in ("custom_chips", "cia_a", "cia_b"):
            block.setVolatile(True)

    # The game loads A5 = jump table and A6 = Globals once in Main and never changes them, so tell Ghidra
    # (not in hunk 0, the startup stub, which runs before they are set).
    from java.math import BigInteger
    context = program.getProgramContext()
    for block in program.getMemory().getBlocks():
        if block.getName().startswith("hunk") and block.isExecute() and not block.getName().startswith("hunk00"):
            context.setValue(context.getRegister("A5"), block.getStart(), block.getEnd(), BigInteger.valueOf(A5_BASE))
            context.setValue(context.getRegister("A6"), block.getStart(), block.getEnd(), BigInteger.valueOf(A6_BASE))

    # Point every jsr/jmp (n,A5) straight at the routine its jump-table entry jumps to, so the decompiler shows a call.
    from ghidra.program.model.symbol import RefType
    listing = program.getListing()
    references = program.getReferenceManager()
    overrides = 0
    for instruction in listing.getInstructions(True):
        match = re.match(r"(jsr|jmp) \((0x[0-9a-f]+),A5\)$", str(instruction))
        if not match:
            continue
        entry = listing.getInstructionAt(space.getAddress(A5_BASE + int(match.group(2), 16)))
        if entry is None or not str(entry).startswith("jmp 0x"):
            continue
        targets = [r.getToAddress() for r in entry.getReferencesFrom() if r.getReferenceType().isFlow()]
        if not targets:
            continue
        kind = RefType.CALL_OVERRIDE_UNCONDITIONAL if match.group(1) == "jsr" else RefType.JUMP_OVERRIDE_UNCONDITIONAL
        reference = references.addMemoryReference(instruction.getAddress(), targets[0], kind, SourceType.USER_DEFINED, 0)
        references.setPrimary(reference, True)
        overrides += 1

    # The text after '#' on a label line becomes that address's repeatable comment, so it shows wherever the
    # label is used (a global's unit, a routine's register arguments).
    from ghidra.program.model.listing import CodeUnit
    comments = 0
    for line in open(os.path.join(TOOLS, "FrontierLabels.txt"), encoding="utf-8"):
        code, _, comment = line.partition("#")
        fields = code.split()
        comment = comment.strip()
        if len(fields) < 3 or fields[1] not in ("FUNC", "OBJECT", "LABEL") or not comment:
            continue
        hunkIndex, offset = HunkToElf.ParseLocation(fields[0])
        at = space.getAddress(HunkToElf.HunkAddress(hunkIndex) + offset)
        if listing.getComment(CodeUnit.REPEATABLE_COMMENT, at) != comment:
            listing.setComment(at, CodeUnit.REPEATABLE_COMMENT, comment)
            comments += 1

    # Data types: ShipData on every ship record of the default model table, Hotspot arrays on the click tables.
    from ghidra.program.model.data import (ArrayDataType, CategoryPath, DataTypeConflictHandler, ShortDataType,
                                           StructureDataType, WordDataType)
    memory = program.getMemory()
    types = program.getDataTypeManager()
    typeCategory = CategoryPath("/Frontier")

    def AddStructure(_name, _fields):
        structure = StructureDataType(typeCategory, _name, 0)
        for fieldName, fieldType in _fields:
            structure.add(fieldType, 2, fieldName, None)
        return types.addDataType(structure, DataTypeConflictHandler.REPLACE_HANDLER)

    def PutData(_at, _type):
        if listing.getDataAt(_at) is not None and listing.getDataAt(_at).getDataType().isEquivalent(_type):
            return 0
        listing.clearCodeUnits(_at, _at.add(_type.getLength() - 1), False)
        listing.createData(_at, _type)
        return 1

    signed, word = ShortDataType.dataType, WordDataType.dataType
    shipData = AddStructure("ShipData", [
        ("forwardThrust", signed), ("reverseThrust", signed), ("gunMounts", word), ("hullMass", signed),
        ("internalCapacity", signed), ("field_0A", word), ("field_0C", word), ("nameStringId", word),
        ("field_10", word), ("field_12", word), ("standardDrive", signed)])
    hotspot = AddStructure("Hotspot", [("x1", signed), ("y1", signed), ("x2", signed), ("y2", signed), ("key", signed)])
    typed = 0
    modelTable = space.getAddress(MODEL_TABLE)
    for entry in range(MODEL_COUNT):
        offset = memory.getInt(modelTable.add(4 * entry))
        if offset <= 0:
            continue
        model = modelTable.add(offset)
        shipOffset = memory.getShort(model.add(0x1C))
        if 0 < shipOffset < 0x4000 and 0x4004 <= (memory.getShort(model.add(shipOffset + 0x0E)) & 0xFFFF) < 0x402C:
            typed += PutData(model.add(shipOffset), shipData)
    for table in HOTSPOT_TABLES:
        at = space.getAddress(table)
        count = 0
        while memory.getShort(at.add(10 * count)) >= 0:
            count += 1
        typed += PutData(at, ArrayDataType(hotspot, count, 10))
finally:
    program.endTransaction(tx, True)
print("labels in file: %d, labels created: %d, functions renamed: %d, functions created: %d, A5 call overrides: %d,"
      " comments set: %d, data typed: %d" % (len(labels), created, renamed, newFunctions, overrides, comments, typed))
