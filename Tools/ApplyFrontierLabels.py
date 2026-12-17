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
COMMODITY_TABLE = 0x01719B8C  # CommodityTable: 31 records in hold order
NO_A5_A6_RANGES = ((0x01521FAA, 0x015270DF),)  # DrawObject .. shape interpreter: A6 = frame, A5 = model data
# Functions whose body auto-analysis gets wrong (code after an early rts is cut off into a FUN_ of its own):
# remove any function that starts inside, then let Ghidra recompute the body from the entry.
BODY_FIXUPS = (0x01527074,)  # RenderModel
# Word-offset jump tables Ghidra cannot follow: 'move.w (T,PC,Dn),Dn' then 'jsr/jmp (B,PC,Dn)'.
# (jump base B, first word, entries, stride in bytes, name prefix, index step). Target = B + word. The words are
# defined as data, and every target not already inside a function becomes one, named <prefix>_<index * step>
# unless it has a better name. A target equal to B (an unused entry) is skipped. Prefix None: the targets are cases
# inside the function that holds the jump, disassembled but not made functions.
JUMP_TABLES = (
    (0x015244F2, 0x015244F2, 7, 2, "PolyEdgeCase", 1),         # ShapeOp_05_Polygon: edge kinds
    (0x015274CA, 0x015274CA, 42, 2, "GenStringCase", 1),       # GeneratedStringTable: string IDs $6000+
    (0x01525BA8, 0x01525BA8, 16, 2, None, 1),                  # ShapeOp_0D_1D_Calc operations
    (0x01527034, 0x01527034, 32, 2, None, 1),                  # ShapeOpTable
    (0x0171955A, 0x0171955A, 16, 2, "AdvertCase", 1),          # bulletin board adverts
    (0x01719C9E, 0x01719C9E, 32, 2, "BulletinCase", 1),        # per-starport bulletin entries
    (0x01906B2E, 0x01906B2E, 0x22, 4, "TrafficDecideCase", 4),  # Traffic_AiTable, slot 6 column
    (0x01906B2E, 0x01906B30, 0x22, 4, "TrafficMoveCase", 4),    # Traffic_AiTable, slot 5 column
    (0x01906BFE, 0x01906C00, 0x22, 4, "TrafficRemovedCase", 4),  # Traffic_ObjectRemoved by AI state
    (0x018006C4, 0x018006C4, 0x1D, 4, "FlightPlayerCase", 4),  # Cockpit_FlightStates, slot 5 column
    (0x018006C4, 0x018006C6, 0x1D, 4, "FlightUpdateCase", 4),  # Cockpit_FlightStates, slot 3 column
    (0x01A00852, 0x01A00852, 0x73, 2, "CommsActionCase", 1),   # Comms actions by message ID - $9800
    (0x01B00D86, 0x01B00D88, 16, 4, None, 1),                  # ContractReactions: {chance, offset}
    (0x015246B0, 0x015246B0, 7, 2, None, 1),                   # PolyEdgeCase_02: skip 1/3/5 model bytes
    (0x01A00FB4, 0x01A00FB4, 7, 2, None, 1),                   # CommsActionCase_6E, first table
    (0x01A00FD4, 0x01A00FD4, 7, 2, None, 1),                   # CommsActionCase_6E, second table
    (0x01700C66, 0x017002F6, 23, 2, "BodyClassCase", 1),       # SystemGen_AddBody: finishing routine per body class
)
# Tables of long code pointers behind 'movea.l (T,An,Dn),Am; jmp (Am)': (jmp address, table address, entries). The
# targets become cases of a switch in the function that holds the jmp.
POINTER_SWITCHES = ((0x0130152E, 0x01301530, 16),)  # Music_UpdateChannel command handlers
# The draw list is threaded code: each node holds handler offsets (node+$C from H5:21598, node+$E from H5:21590) that
# the renderer writes as immediates, and each handler ends by jumping to the next one. The handlers (RenderNode_* in
# FrontierLabels.txt) run with A5 and A6 set by the nodes before them, never the jump table and Globals.
DRAW_LIST_HANDLERS = (0x0152152E, 0x01521C27)
# Plain word arrays that linear disassembly turned into junk: (address, words).
# Data tables that an old disassembly ran into: (address, bytes). Instructions there that no function owns are
# junk and are cleared (AxisPermutations behind SubModelSetAxes/ShapeOp_1C, SpecialSectors).
NOT_CODE = ((0x01525352, 0x66), (0x01C02494, 0xBC))
DATA_WORDS = ((0x015216F4, 9), (0x015217E4, 0x150), (0x01B00D86, 0x20))  # GlowRadii, GlowSpanShapes, ContractReactions
# Routines that take a callback in A3 (A5 offsets): the code a 'lea' hands them is a function.
CALLBACK_TAKERS = (0x276, 0x27C)  # ForEachObject, ForEachOnScreenObject
# Interrupt and input handlers (VBlankServer, BlitterHandler, CopperHandler, InputHandler). Every global they or their
# callees write changes behind the main code's back, so it is split into a volatile memory block: otherwise the
# decompiler folds a polling loop such as WaitVBlank into an endless one and drops the code after it.
INTERRUPT_HANDLERS = (0x0152AFA0, 0x0152B0B8, 0x0152AF50, 0x0152B204)
GLOBALS_BLOCK = (0x01400000, 0x01500000)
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
GENERATED = re.compile(r"^((A5|Mod[0-9A-F]{2})(Fn)?|[A-Za-z]+Case)_[0-9A-F]+$")
DEFAULT = re.compile(r"^(FUN|LAB|DAT|PTR|thunk_FUN)_")


def AddSecondary(_at, _name):
    if _name not in [s.getName() for s in symbols.getSymbols(_at)]:
        symbols.createLabel(_at, _name, SourceType.USER_DEFINED)
        return 1
    return 0


created = renamed = newFunctions = 0
listing = program.getListing()
# Data types and register signatures from FrontierTypes.txt. Structures are built at the stated offsets (the records
# are only partly understood, so the gaps stay undefined) in category /Frontier, replacing an earlier version. A
# signature gives a routine custom storage: its result and arguments in the registers the code uses, typed, so the
# decompiler shows GetObjectA0's A0 as a returned Object pointer instead of dropping it. The calling convention set
# above stays: it still says which registers the routine changes.
from ghidra.program.model.data import (CategoryPath, StructureDataType, PointerDataType, ArrayDataType,
                                       DataTypeConflictHandler, VoidDataType, ByteDataType, SignedByteDataType,
                                       WordDataType, ShortDataType, DWordDataType, IntegerDataType, QWordDataType,
                                       LongLongDataType, CharDataType)
from ghidra.program.model.listing import ParameterImpl, ReturnParameterImpl, VariableStorage, Function

FunctionUpdateType = Function.FunctionUpdateType

CATEGORY = CategoryPath("/Frontier")
BASIC = {"u8": ByteDataType.dataType, "s8": SignedByteDataType.dataType, "u16": WordDataType.dataType,
         "s16": ShortDataType.dataType, "u32": DWordDataType.dataType, "s32": IntegerDataType.dataType,
         "u64": QWordDataType.dataType, "s64": LongLongDataType.dataType, "char": CharDataType.dataType,
         "void": VoidDataType.dataType}
manager = program.getDataTypeManager()
structs, signatures, dataItems, enums = [], [], [], []
current = None
for lineNumber, line in enumerate(open(os.path.join(TOOLS, "FrontierTypes.txt"), encoding="utf-8"), 1):
    comment = line.split("#", 1)[1].strip() if "#" in line else None
    words = line.split("#", 1)[0].split()
    if not words:
        continue
    if words[0] == "STRUCT":
        structs.append((words[1], int(words[2], 16), comment, []))
        current = structs[-1]
    elif words[0] == "ENUM":
        enums.append((words[1], int(words[2], 16), comment, []))
        current = enums[-1]
    elif words[0] == "SIGNATURE":
        signatures.append((words[1], words[2], words[3:], lineNumber))
    elif words[0] == "DATA":
        dataItems.append((words[1], words[2], lineNumber))
    elif current in enums:  # a value: <value hex> <name>
        current[3].append((int(words[0], 16), words[1], comment))
    else:
        current[3].append((int(words[0], 16), words[1], words[2], comment))


def TypeNamed(_text):
    count = None
    if _text.endswith("]"):
        _text, count = _text[:-1].split("[")
    pointer = _text.endswith("*")
    base = _text.rstrip("*")
    dataType = BASIC.get(base) or manager.getDataType(CATEGORY, base)
    if dataType is None:
        raise ValueError("FrontierTypes.txt: unknown type %s" % base)
    if pointer:
        dataType = PointerDataType(dataType, 4, manager)
    if count is not None:
        dataType = ArrayDataType(dataType, int(count, 0), dataType.getLength())
    return dataType


def Storage(_register, _dataType):
    if "+" in _register:  # a value in several registers, most significant (lowest offset) first: D0+D1+D2
        parts = [program.getRegister(name) for name in _register.split("+")]
        if None in parts or sum(part.getMinimumByteSize() for part in parts) != _dataType.getLength():
            raise ValueError("FrontierTypes.txt: %s cannot hold %s" % (_register, _dataType.getName()))
        return VariableStorage(program, parts)
    if _dataType.getLength() not in (1, 2, 4):
        raise ValueError("FrontierTypes.txt: %s cannot hold %s" % (_register, _dataType.getName()))
    suffix = {1: "b", 2: "w", 4: ""}[_dataType.getLength()]
    return VariableStorage(program, program.getRegister(_register + suffix))


typesChanged = signaturesSet = 0
tx = program.startTransaction("Types and signatures")
try:
    from ghidra.program.model.data import EnumDataType
    for name, size, comment, values in enums:  # before the structures, which may use them
        built = EnumDataType(CATEGORY, name, size, manager)
        built.setDescription(comment or "")
        for value, valueName, valueComment in values:
            built.add(valueName, value, valueComment or "")
        existing = manager.getDataType(CATEGORY, name)

        def EnumShape(_enum):
            return (_enum.getLength(), _enum.getDescription() or "",
                    sorted((n, _enum.getValue(n), _enum.getComment(n) or "") for n in _enum.getNames()))
        if existing is None:
            manager.addDataType(built, DataTypeConflictHandler.REPLACE_HANDLER)
            typesChanged += 1
        elif EnumShape(existing) != EnumShape(built):
            existing.replaceWith(built)
            existing.setDescription(built.getDescription())
            typesChanged += 1
    for name, size, comment, fields in structs:  # empty first, so the records can point at each other
        if manager.getDataType(CATEGORY, name) is None:
            manager.addDataType(StructureDataType(CATEGORY, name, size), DataTypeConflictHandler.REPLACE_HANDLER)
    for name, size, comment, fields in structs:
        built = StructureDataType(CATEGORY, name, size, manager)
        built.setDescription(comment or "")
        for offset, typeText, fieldName, fieldComment in fields:
            dataType = TypeNamed(typeText)
            built.replaceAtOffset(offset, dataType, dataType.getLength(), fieldName, fieldComment)
        existing = manager.getDataType(CATEGORY, name)

        def Shape(_structure):
            return (_structure.getLength(), _structure.getDescription() or "",
                    [(c.getOffset(), c.getLength(), c.getDataType().getDisplayName(), c.getFieldName() or "",
                      c.getComment() or "") for c in _structure.getDefinedComponents()])
        if Shape(existing) != Shape(built):
            existing.replaceWith(built)
            existing.setDescription(built.getDescription())
            typesChanged += 1
finally:
    program.endTransaction(tx, True)

fileNames = set(name for address, size, kind, name in labels)
tx = program.startTransaction("Apply FrontierLabels.txt")
try:
    for address, size, kind, name in labels:
        at = space.getAddress(address)
        if kind == "FUNC":
            function = functions.getFunctionAt(at)
            if function is not None and function.getBody().getNumAddresses() <= 1 and listing.getInstructionAt(at) is None:
                functions.removeFunction(at)  # made on undisassembled bytes (computed jsr targets): redo it
                function = None
            if function is None:
                if listing.getInstructionAt(at) is None:
                    straddling = listing.getCodeUnitContaining(at)
                    if straddling is not None and straddling.getAddress() != at and functions.getFunctionContaining(at) is None:
                        listing.clearCodeUnits(straddling.getAddress(), at, False)  # misaligned junk over a known entry
                    disassemble(at)
                function = createFunction(at, name)
                newFunctions += 1 if function else 0
                if function is not None:
                    continue
            if function is not None:
                current = function.getName()
                if current == name:
                    continue
                stem = re.match(r"^[A-Za-z]+_[0-9A-F]{2}(?=_|$)", name)
                replace = (DEFAULT.match(current) or (GENERATED.match(current) and not GENERATED.match(name))
                           or (not GENERATED.match(current) and current not in fileNames)  # renamed in the file
                           or name.startswith(current + "_")  # a refined name: ShapeOp_03 -> ShapeOp_03_Triangle
                           or (stem and current.startswith(stem.group(0) + "_")))  # a corrected one: ShapeOp_03_Line
                if replace:
                    for symbol in list(symbols.getSymbols(at)):
                        if symbol.getName() == name and symbol != function.getSymbol():
                            symbol.delete()  # the same name as a plain label: the function takes it over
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
    # A name the file gives at one address and the program also has at another (a label moved in the file): drop the
    # stale plain label.
    where = {}
    for address, size, kind, name in labels:
        where.setdefault(name, set()).add(address)
    for name, addresses in where.items():
        for symbol in list(symbols.getGlobalSymbols(name)):
            if symbol.getAddress().getOffset() not in addresses and symbol.getSymbolType().toString() == "Label" \
                    and symbol.getSource() != SourceType.DEFAULT:
                symbol.delete()
                created += 1
    # A plain label the file renamed: the new name was added above, so drop the old one, a user-defined label at a
    # labelled address whose name the file no longer has anywhere (generated secondaries such as A5_032A stay).
    for address in set(a for names in where.values() for a in names):
        for symbol in list(symbols.getSymbols(space.getAddress(address))):
            name = symbol.getName()
            if symbol.getSymbolType().toString() == "Label" and symbol.isGlobal() and symbol.getSource() == SourceType.USER_DEFINED \
                    and name not in fileNames and not GENERATED.match(name) and not DEFAULT.match(name):
                symbol.delete()
                renamed += 1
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

    # Except in the 3D renderer, where A6 is an object or render frame and A5 walks model data: no assumption there,
    # and drop the references that the wrong assumption made from A5/A6-relative operands.
    listing = program.getListing()
    references = program.getReferenceManager()
    unassumed = 0
    for low, high in NO_A5_A6_RANGES:
        start, end = space.getAddress(low), space.getAddress(high)
        for register in ("A5", "A6"):
            context.remove(start, end, context.getRegister(register))
        for instruction in listing.getInstructions(program.getAddressFactory().getAddressSet(start, end), True):
            for operand in range(instruction.getNumOperands()):
                text = instruction.getDefaultOperandRepresentation(operand)
                if re.search(r"[(,-]A[0-7][)+,]", text):
                    for reference in instruction.getOperandReferences(operand):
                        references.delete(reference)
                        unassumed += 1

    # Code that only indirect jumps reach: jump-table targets and callbacks. Defined after the A5/A6 context, so
    # the new instructions get it too.
    from ghidra.program.model.data import WordDataType
    from ghidra.program.model.symbol import SourceType as Source
    memory = program.getMemory()
    discovered = 0

    def DefineWords(_at, _count):
        for index in range(_count):
            at = _at.add(2 * index)
            unit = listing.getCodeUnitContaining(at)
            if listing.getInstructionContaining(at) is not None:
                continue  # never overwrite code
            if unit is not None and listing.getDefinedDataAt(at) is not None and unit.getLength() == 2:
                continue
            listing.clearCodeUnits(at, at.add(1), False)
            listing.createData(at, WordDataType.dataType)
            for reference in references.getReferencesTo(at):
                if reference.getReferenceType().isFlow():
                    references.delete(reference)
            for symbol in symbols.getSymbols(at):
                if symbol.getSource() == Source.ANALYSIS and re.match(r"^(caseD|switchD|switchdataD)_", symbol.getName()):
                    symbol.delete()

    def MakeFunction(_at, _name, _split=False):
        global discovered
        existing = functions.getFunctionAt(_at)
        if existing is not None:
            if _name and DEFAULT.match(existing.getName()):
                existing.setName(_name, SourceType.USER_DEFINED)
            return
        if functions.getFunctionContaining(_at) is not None and not _split:
            if listing.getInstructionAt(_at) is None:
                disassemble(_at)
            return
        if listing.getInstructionAt(_at) is None:
            disassemble(_at)
        if listing.getInstructionAt(_at) is not None and createFunction(_at, _name) is not None:
            discovered += 1

    # Functions Ghidra made on a LABEL or OBJECT symbol of FrontierLabels.txt (the ELF carries them): a place inside a
    # routine, or data. Remove them; an OBJECT's bytes stop being code, and the routines around get their bodies back.
    from ghidra.app.cmd.function import CreateFunctionCmd
    from ghidra.util.task import TaskMonitor
    from ghidra.program.model.listing import FlowOverride
    strayFunctions = 0
    for address, size, kind, name in labels:
        if kind != "FUNC" and symbols.isExternalEntryPoint(space.getAddress(address)):
            symbols.removeExternalEntryPoint(space.getAddress(address))  # the ELF exports every symbol: not code
            strayFunctions += 1
        function = functions.getFunctionAt(space.getAddress(address))
        if kind == "FUNC" or function is None or function.getName() != name:
            continue
        body = function.getBody()
        sources = [r.getFromAddress() for r in references.getReferencesTo(function.getEntryPoint())
                   if r.getReferenceType().isFlow() and not body.contains(r.getFromAddress())]
        functions.removeFunction(function.getEntryPoint())
        strayFunctions += 1
        for source in sources:
            user = listing.getInstructionAt(source)
            if user is not None and user.getFlowOverride() == FlowOverride.CALL_RETURN and not user.getFlowType().isComputed():
                user.setFlowOverride(FlowOverride.NONE)  # was a tail call to it
        if kind == "OBJECT" and not sources:
            # The bogus disassembly can run on from the data into real code: clear it all, then disassemble again
            # from every flow that enters the range from outside, which restores the real code where it starts.
            listing.clearCodeUnits(body.getMinAddress(), body.getMaxAddress(), False)
            entries = []
            for piece in body:
                before = listing.getInstructionBefore(piece.getMinAddress())
                if before is not None and before.getFallThrough() is not None and piece.contains(before.getFallThrough()):
                    entries.append((before.getFallThrough(), before.getAddress()))
                at = piece.getMinAddress()
                while at.compareTo(piece.getMaxAddress()) <= 0:
                    for r in references.getReferencesTo(at):
                        if r.getReferenceType().isFlow() and not body.contains(r.getFromAddress()):
                            entries.append((at, r.getFromAddress()))
                    at = at.add(1)
            for at, source in entries:
                if at.getOffset() != address:
                    disassemble(at)
                sources.append(source)
        for source in sources:
            owner = functions.getFunctionContaining(source)
            if owner is not None:
                CreateFunctionCmd.fixupFunctionBody(program, owner, TaskMonitor.DUMMY)

    for low, count in NOT_CODE:
        span = program.getAddressFactory().getAddressSet(space.getAddress(low), space.getAddress(low + count - 1))
        junk = [i for i in listing.getInstructions(span, True) if functions.getFunctionContaining(i.getAddress()) is None]
        for instruction in junk:
            for reference in list(references.getReferencesTo(instruction.getAddress())):
                if reference.getReferenceType().isFlow():
                    references.delete(reference)
            listing.clearCodeUnits(instruction.getAddress(), instruction.getMaxAddress(), False)
            strayFunctions += 1
    for low, count in DATA_WORDS:
        DefineWords(space.getAddress(low), count)
    for base, first, entries, stride, prefix, step in JUMP_TABLES:
        targets = {}
        for index in range(entries):
            at = space.getAddress(first + stride * index)
            DefineWords(at, 1)
            target = base + memory.getShort(at)
            if target != base and target not in targets:
                targets[target] = index * step
        if prefix is None:
            for target in sorted(targets):
                at = space.getAddress(target)
                if listing.getInstructionAt(at) is None:
                    data = listing.getDefinedDataContaining(at)
                    if data is not None and not any(f <= target < f + s_ * n for _, f, n, s_, _, _ in JUMP_TABLES):
                        listing.clearCodeUnits(data.getAddress(), data.getMaxAddress(), False)  # a table entry is code
                    disassemble(at)
                    if listing.getInstructionAt(at) is not None:
                        discovered += 1
            continue
        for target in sorted(targets):  # an entry of the table is a routine even inside another one's body
            MakeFunction(space.getAddress(target), "%s_%02X" % (prefix, targets[target]), True)

    # Shared tails: Ghidra's Shared Return Calls analysis makes a function where several routines jump to a common
    # tail. Every routine of the game has a name in FrontierLabels.txt, so a FUN_ that nothing calls (only jumps
    # reach it) is such a tail: remove it, and the branches into it become ordinary jumps again.
    for function in list(functions.getFunctions(True)):
        if function.isThunk() or not function.getName().startswith("FUN_"):
            continue
        entry = function.getEntryPoint()
        incoming = list(references.getReferencesTo(entry))
        users = [listing.getInstructionAt(r.getFromAddress()) for r in incoming]
        if not incoming or any(not r.getReferenceType().isFlow() for r in incoming) \
                or any(u is None or re.match(r"(jsr|bsr)", str(u)) for u in users):
            continue
        functions.removeFunction(entry)
        strayFunctions += 1
        for user in users:
            if user.getFlowOverride() == FlowOverride.CALL_RETURN and not user.getFlowType().isComputed():
                user.setFlowOverride(FlowOverride.NONE)
            owner = functions.getFunctionContaining(user.getAddress())
            if owner is not None:
                CreateFunctionCmd.fixupFunctionBody(program, owner, TaskMonitor.DUMMY)
    for instruction in listing.getInstructions(True):
        match = re.match(r"lea \((-?0x[0-9a-f]+),PC\),A3$", str(instruction))
        if not match:
            continue
        follower = instruction.getNext()
        for _ in range(4):
            if follower is None:
                break
            call = re.match(r"(jsr|jmp) \((0x[0-9a-f]+),A5\)$", str(follower))
            if call and int(call.group(2), 16) in CALLBACK_TAKERS:
                for reference in instruction.getReferencesFrom():
                    MakeFunction(reference.getToAddress(), None)
                break
            follower = follower.getNext()
    # Flow from real code that stops at a conflict: a misaligned junk instruction or a stray data unit sits where an
    # instruction inside a function falls through. If nothing but guessed references (constant propagation through an
    # address register) points at the blocker, the flow wins: clear it and disassemble again.
    def Blocker(_at):
        if listing.getInstructionAt(_at) is not None:
            return None
        unit = listing.getCodeUnitContaining(_at)
        if unit is None:
            return None
        if unit.getAddress() != _at:
            return unit  # a misaligned instruction or data unit straddles the continuation
        if listing.getDefinedDataAt(_at) is None:
            # Undefined bytes: after a call to a routine Ghidra found does not return, leave them. Unless Ghidra tried
            # and failed here because the instruction would overlap data: then that data is the blocker.
            failed = [b for b in program.getBookmarkManager().getBookmarks(_at, "Error")
                      if "conflicting data" in b.getComment()]
            following = listing.getDefinedDataAfter(_at)
            if failed and following is not None and following.getAddress().subtract(_at) < 22:
                return following if following.getDataType().getName().startswith("undefined") else None
            return None
        return unit if unit.getDataType().getName().startswith("undefined") else None

    def Guessed(_unit):
        found = []
        for reference in references.getReferencesTo(_unit.getAddress()):
            user = listing.getInstructionAt(reference.getFromAddress())
            operand = reference.getOperandIndex()
            text = user.getDefaultOperandRepresentation(operand) if user is not None and operand >= 0 else ""
            if reference.getReferenceType().isFlow():
                continue  # a jump or call to it is evidence for code, not against
            if not re.search(r"\(-?0x[0-9a-f]+,A[0-7]\)", text):
                return None
            found.append(reference)
        return found

    from ghidra.app.cmd.function import CreateFunctionCmd
    from ghidra.util.task import TaskMonitor

    def Owner(_instruction):
        owner = functions.getFunctionContaining(_instruction.getAddress())
        source = _instruction.getFallFrom()
        while owner is None and source is not None:  # code Ghidra has not put in its function's body yet
            owner = functions.getFunctionContaining(source)
            previous = listing.getInstructionAt(source)
            source = previous.getFallFrom() if previous is not None else None
        return owner

    repaired = 0
    grown = set()
    for _ in range(8):
        before = repaired
        for instruction in list(listing.getInstructions(True)):
            continuations = list(instruction.getFlows())
            if instruction.hasFallthrough():
                continuations.append(instruction.getFallThrough())
            for at in continuations:
                unit = Blocker(at)
                if unit is None or functions.getFunctionAt(unit.getAddress()) is not None:
                    continue
                if any(symbol.getSource() == SourceType.USER_DEFINED for symbol in symbols.getSymbols(unit.getAddress())):
                    continue
                owner = Owner(instruction)
                guessed = Guessed(unit) if owner is not None else None
                if guessed is None:
                    continue
                for reference in guessed:
                    references.delete(reference)
                listing.clearCodeUnits(min(at, unit.getAddress()), unit.getMaxAddress(), False)
                disassemble(at)
                if listing.getInstructionAt(at) is not None:
                    repaired += 1
                    grown.add(owner.getEntryPoint())
        if repaired == before:
            break
    for entry in grown:
        CreateFunctionCmd.fixupFunctionBody(program, functions.getFunctionAt(entry), TaskMonitor.DUMMY)
    # Every call target is a routine, also one inside another routine's body (a second entry: Ghidra splits the
    # body). Code found after analysis, such as an unreferenced routine, calls others that analysis never saw.
    for instruction in list(listing.getInstructions(True)):
        if instruction.getFlowType().isCall() and not instruction.getFlowType().isComputed():
            for target in instruction.getFlows():
                if functions.getFunctionAt(target) is not None or memory.getBlock(target) is None \
                        or not memory.getBlock(target).isExecute():
                    continue
                if listing.getInstructionAt(target) is None:
                    disassemble(target)
                if listing.getInstructionAt(target) is not None and createFunction(target, None) is not None:
                    discovered += 1
    # Error bookmarks left on bytes that are now code or data (from an earlier, wrong disassembly).
    bookmarks = program.getBookmarkManager()
    for bookmark in list(bookmarks.getBookmarksIterator("Error")):
        at = bookmark.getAddress()
        if listing.getInstructionAt(at) is not None or listing.getDefinedDataContaining(at) is not None:
            bookmarks.removeBookmark(bookmark)
        elif (memory.getShort(at) == 0 and not program.getReferenceManager().hasReferencesTo(at)
              and "conflicting instruction" in bookmark.getComment()):
            bookmarks.removeBookmark(bookmark)  # an attempt on unreferenced zero padding that ran into real code

    # Point every jsr/jmp (n,A5) straight at the routine its jump-table entry jumps to, so the decompiler shows a call.
    from ghidra.program.model.symbol import RefType
    from ghidra.program.model.listing import FlowOverride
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
        # A jmp through the table is a tail call: call-then-return, so the override reference is a call too.
        for old in instruction.getReferencesFrom():
            if old.getReferenceType() == RefType.JUMP_OVERRIDE_UNCONDITIONAL:
                references.delete(old)
        if match.group(1) == "jmp" and instruction.getFlowOverride() != FlowOverride.CALL_RETURN:
            instruction.setFlowOverride(FlowOverride.CALL_RETURN)
        reference = references.addMemoryReference(instruction.getAddress(), targets[0], RefType.CALL_OVERRIDE_UNCONDITIONAL,
                                                  SourceType.USER_DEFINED, 0)
        references.setPrimary(reference, True)
        overrides += 1

    # Other indirect jumps. Through a module or object pointer ('jmp (n,An)', memory-indirect) they are tail calls, so
    # the decompiler shows a call instead of failing to find a jump table. Through a PC-relative word table they are
    # tail calls when every target is a function, and switches when every target is inside the same function.
    from ghidra.program.model.pcode import JumpTable
    tableTargets = {}
    for base, first, entries, stride, prefix, step in JUMP_TABLES:
        for index in range(entries):
            target = base + memory.getShort(space.getAddress(first + stride * index))
            if target != base:
                tableTargets.setdefault(base, set()).add(target)
    switches = 0
    thunksMade = 0

    # A 'jsr (B,PC,Xn)' through a table whose targets are all routines calls one of them: a computed-call reference to
    # each makes the dispatcher show up among their callers (the decompiler still shows one indirect call).
    for instruction in listing.getInstructions(True):
        call = re.match(r"jsr \((0x[0-9a-f]+),PC,[AD][0-7]w?\*0x1\)$", str(instruction))
        if not call or int(call.group(1), 16) not in tableTargets:
            continue
        targets = sorted(tableTargets[int(call.group(1), 16)])
        if not all(functions.getFunctionAt(space.getAddress(t)) for t in targets):
            continue
        have = set(r.getToAddress().getOffset() for r in instruction.getReferencesFrom()
                   if r.getReferenceType() == RefType.COMPUTED_CALL)
        for t in targets:
            if t not in have:
                references.addMemoryReference(instruction.getAddress(), space.getAddress(t), RefType.COMPUTED_CALL,
                                              SourceType.USER_DEFINED, 0)
                switches += 1

    # A switch override lives in its function's namespace: drop one whose jump has since moved to another function
    # (a split such as PolySkipEdges), so the owner gets it written afresh.
    def Overridden(_function, _jump):
        for space_ in symbols.getChildren(_function.getSymbol()):
            if space_.getName() == "override":
                for child in symbols.getChildren(space_):
                    if child.getName() == "jmp_%08x" % _jump.getOffset():
                        return child
        return None

    for function in functions.getFunctions(True):
        for space_ in [s for s in symbols.getChildren(function.getSymbol()) if s.getName() == "override"]:
            for child in list(symbols.getChildren(space_)):
                jump = re.match(r"jmp_([0-9a-f]{8})$", child.getName())
                if jump and not function.getBody().contains(space.getAddress(int(jump.group(1), 16))):
                    child.delete()
                    switches += 1

    for instruction in listing.getInstructions(True):
        text = str(instruction)
        tail = re.match(r"jmp (\(-?0x[0-9a-f]+,A[0-5]\)|\(\[.*\]\))$", text)
        table = re.match(r"jmp \((0x[0-9a-f]+),PC,D[0-7]w?\*0x1\)$", text)
        if table:
            targets = sorted(tableTargets.get(int(table.group(1), 16), ()))
            owner = functions.getFunctionContaining(instruction.getAddress())
            inside = owner is not None and targets and all(owner.getBody().contains(space.getAddress(t)) or
                                                           functions.getFunctionContaining(space.getAddress(t)) is None
                                                           for t in targets)
            if targets and inside and not any(functions.getFunctionAt(space.getAddress(t)) for t in targets):
                if instruction.getFlowOverride() == FlowOverride.CALL_RETURN:
                    instruction.setFlowOverride(FlowOverride.NONE)  # a tail call until its table was known
                    switches += 1
                done = set(r.getToAddress().getOffset() for r in instruction.getReferencesFrom()
                           if r.getReferenceType() == RefType.COMPUTED_JUMP and r.getSource() == SourceType.USER_DEFINED)
                if set(targets) <= done and Overridden(owner, instruction.getAddress()) is not None:
                    continue
                from java.util import ArrayList
                destinations = ArrayList()
                for t in targets:
                    destinations.add(space.getAddress(t))
                JumpTable(instruction.getAddress(), destinations, True, 0).writeOverride(owner)  # format 0: default
                for t in targets:
                    if t not in done:
                        references.addMemoryReference(instruction.getAddress(), space.getAddress(t),
                                                      RefType.COMPUTED_JUMP, SourceType.USER_DEFINED, 0)
                CreateFunctionCmd.fixupFunctionBody(program, owner, TaskMonitor.DUMMY)
                switches += 1
                continue
            tail = True
        if tail and instruction.getFlowOverride() != FlowOverride.CALL_RETURN:
            instruction.setFlowOverride(FlowOverride.CALL_RETURN)
            overrides += 1

    # A function that is nothing but one branch to another function (a module slot: Mod0C_07 bra.w Mod0CFn_07) is a
    # thunk of it, as Ghidra's own analysis makes it when it sees the stub first.
    for function in list(functions.getFunctions(True)):
        if function.isThunk():
            jump = listing.getInstructionAt(function.getEntryPoint())
            if jump is not None and jump.getFlowOverride() == FlowOverride.CALL_RETURN \
                    and re.match(r"(bra(\.[bw])?|jmp) 0x[0-9a-f]+(\.l)?$", str(jump)):
                jump.setFlowOverride(FlowOverride.NONE)  # a thunk's own jump stays a jump
                thunksMade += 1
            continue
        if function.getBody().getNumAddresses() > 6:
            continue
        only = listing.getInstructionAt(function.getEntryPoint())
        if only is None or only.getMaxAddress().compareTo(function.getBody().getMaxAddress()) != 0:
            continue
        targets = list(only.getFlows())
        if re.match(r"(bra(\.[bw])?|jmp) 0x[0-9a-f]+(\.l)?$", str(only)) and len(targets) == 1:  # the override hides it
            target = functions.getFunctionAt(targets[0])
            if target is not None and target != function:
                if only.getFlowOverride() == FlowOverride.CALL_RETURN:
                    only.setFlowOverride(FlowOverride.NONE)
                function.setThunkedFunction(target)
                thunksMade += 1

    # A branch onto another function's entry is a tail call, conditional or not (PolyEdgeCase_02 bmi PolySkipEdges):
    # without the override the decompiler follows it and inlines the other function.
    def MarkTails():
        changed = 0
        for instruction in listing.getInstructions(True):
            flow = instruction.getFlowType()
            if instruction.getFlowOverride() == FlowOverride.CALL_RETURN and not flow.isComputed() \
                    and re.match(r"(b[a-z]{2}|dbcc|db[a-z]{1,2})(\.[bw])?\s|(bra|jmp)(\.[bwl])?\s+0x", str(instruction)) \
                    and not str(instruction).startswith("bsr") and instruction.getFlows() \
                    and all(functions.getFunctionAt(t) is None for t in instruction.getFlows()):
                instruction.setFlowOverride(FlowOverride.NONE)  # stale: its target is no longer a routine
                changed += 1
                continue
            if not flow.isJump() or flow.isComputed() or instruction.getFlowOverride() == FlowOverride.CALL_RETURN:
                continue
            owner = functions.getFunctionContaining(instruction.getAddress())
            if owner is not None and owner.isThunk():
                continue  # a thunk's jump is what makes it a thunk
            for target in instruction.getFlows():
                if owner is not None and functions.getFunctionAt(target) is not None and target != owner.getEntryPoint():
                    instruction.setFlowOverride(FlowOverride.CALL_RETURN)
                    changed += 1
                    break
        return changed

    conditionalTails = MarkTails()

    for jump, table, entries in POINTER_SWITCHES:
        instruction = listing.getInstructionAt(space.getAddress(jump))
        owner = functions.getFunctionContaining(space.getAddress(jump))
        if instruction is not None and instruction.getFlowOverride() == FlowOverride.CALL_RETURN:
            instruction.setFlowOverride(FlowOverride.NONE)  # Shared Return Calls took it for a tail call
            switches += 1
        targets = sorted(set(memory.getInt(space.getAddress(table + 4 * n)) & 0xFFFFFFFF for n in range(entries)))
        done = set(r.getToAddress().getOffset() for r in instruction.getReferencesFrom()
                   if r.getReferenceType() == RefType.COMPUTED_JUMP and r.getSource() == SourceType.USER_DEFINED)
        if owner is None or set(targets) <= done:
            continue
        from java.util import ArrayList
        destinations = ArrayList()
        for target in targets:
            destinations.add(space.getAddress(target))
            references.addMemoryReference(instruction.getAddress(), space.getAddress(target), RefType.COMPUTED_JUMP,
                                          SourceType.USER_DEFINED, 0)
        JumpTable(instruction.getAddress(), destinations, True, 0).writeOverride(owner)  # format 0: default
        CreateFunctionCmd.fixupFunctionBody(program, owner, TaskMonitor.DUMMY)
        switches += 1

    # 'jmp (An)' where An holds the routine's own return address, popped by 'movea.l (SP)+,An' (with only stack
    # releases after it, or as the routine's first instruction with An never written again), is a return: the polygon
    # routines hand a span buffer on the stack back to their caller this way.
    for instruction in listing.getInstructions(True):
        bare = re.match(r"jmp \((A[0-6])\)$", str(instruction))
        owner = functions.getFunctionContaining(instruction.getAddress()) if bare else None
        if owner is None or instruction.getFlowOverride() == FlowOverride.RETURN:
            continue
        register, popped = bare.group(1), False
        back = instruction.getPrevious()
        for _ in range(3):
            if back is None:
                break
            if str(back) == "movea.l (SP)+,%s" % register:
                popped = True
                break
            if not re.match(r"lea \(-?0x[0-9a-f]+,SP\),SP$", str(back)):
                break
            back = back.getPrevious()
        if not popped and str(listing.getInstructionAt(owner.getEntryPoint())) == "movea.l (SP)+,%s" % register:
            writes = [x for x in listing.getInstructions(owner.getBody(), True) if str(x).endswith("," + register)]
            popped = len(writes) == 1
        if popped:
            instruction.setFlowOverride(FlowOverride.RETURN)
            overrides += 1

    # Computed flow references that analysis guessed wrong: through 'jsr (n,A5)' it read the jump-table instruction
    # ($4EF9 = jmp) as a pointer, and through a register index it picked an arbitrary value. A computed reference that
    # does not land on the start of an instruction in executable memory is deleted.
    guesses = 0
    for instruction in listing.getInstructions(True):
        for reference in instruction.getReferencesFrom():
            if not reference.getReferenceType().isComputed() or not reference.getReferenceType().isFlow():
                continue
            target = reference.getToAddress()
            block = memory.getBlock(target)
            if block is None or not block.isExecute() or listing.getInstructionAt(target) is None:
                references.delete(reference)
                guesses += 1

    # Code that no function owns although a branch or fall-through from inside a function reaches it: that function's
    # body is stale (computed before a split, a removed tail or a cleared override). Recompute it, until nothing changes.
    while True:
        stale = set()
        for instruction in listing.getInstructions(True):
            at = instruction.getAddress()
            if functions.getFunctionContaining(at) is not None:
                continue
            sources = [r.getFromAddress() for r in references.getReferencesTo(at)
                       if r.getReferenceType().isFlow() and not r.getReferenceType().isCall()]
            before = listing.getInstructionBefore(at)
            if before is not None and before.getFallThrough() == at:
                sources.append(before.getAddress())
            for source in sources:
                owner = functions.getFunctionContaining(source)
                user = listing.getInstructionAt(source)
                if owner is not None and user is not None and user.getFlowOverride() != FlowOverride.CALL_RETURN:
                    stale.add(owner.getEntryPoint())
        grownNow = 0
        for entry in stale:
            function = functions.getFunctionAt(entry)
            size = function.getBody().getNumAddresses()
            CreateFunctionCmd.fixupFunctionBody(program, function, TaskMonitor.DUMMY)
            if functions.getFunctionAt(entry).getBody().getNumAddresses() != size:
                grownNow += 1
        repaired += grownNow
        if not grownNow:
            break
        conditionalTails += MarkTails()  # the grown bodies may branch onto other routines' entries

    # Volatile globals: the writes of the interrupt handlers and everything they call, in ranges merged across small gaps.
    sizes = {"b": 1, "w": 2, "l": 4}
    written = set()
    seen, pending = set(), [functions.getFunctionAt(space.getAddress(a)) for a in INTERRUPT_HANDLERS]
    while pending:
        function = pending.pop()
        if function is None or function.getEntryPoint() in seen:
            continue
        seen.add(function.getEntryPoint())
        for instruction in listing.getInstructions(function.getBody(), True):
            for reference in instruction.getReferencesFrom():
                if reference.getReferenceType().isCall():
                    pending.append(functions.getFunctionAt(reference.getToAddress()))
                elif reference.getReferenceType().isWrite():
                    at = reference.getToAddress().getOffset()
                    if GLOBALS_BLOCK[0] <= at < GLOBALS_BLOCK[1]:
                        suffix = re.match(r"\w+\.([bwl])", str(instruction))
                        for offset in range(sizes[suffix.group(1)] if suffix else 1):
                            written.add(at + offset)
    ranges = []
    for at in sorted(written):
        if ranges and at - ranges[-1][1] <= 4:
            ranges[-1][1] = at
        else:
            ranges.append([at, at])
    madeVolatile = 0
    for low, high in ranges:
        start, end = space.getAddress(low), space.getAddress(high)
        block = memory.getBlock(start)
        if block.isVolatile() and block.getStart() == start and block.getEnd() == end:
            continue
        if block.getStart() != start:
            memory.split(block, start)
            block = memory.getBlock(start)
        if block.getEnd() != end:
            memory.split(block, end.add(1))
            block = memory.getBlock(start)
        block.setVolatile(True)
        block.setName("hunk04_volatile_%x" % low)
        madeVolatile += 1
    # In those ranges a global that every instruction reads and writes at one width gets that width, where analysis
    # left an undefined of another size (VBlankFlag is a word that analysis had made 4 bytes).
    from ghidra.program.model.data import Undefined
    for low, high in ranges:
        for at in range(low, high + 1):
            data = listing.getDataAt(space.getAddress(at))
            if data is None or not data.getDataType().getName().startswith("undefined"):
                continue
            widths = set()
            for reference in program.getReferenceManager().getReferencesTo(data.getAddress()):
                user = listing.getInstructionAt(reference.getFromAddress())
                suffix = re.match(r"\w+\.([bwl]) ", str(user)) if user else None
                widths.add(sizes[suffix.group(1)] if suffix else None)
            if len(widths) == 1 and None not in widths and widths != {data.getLength()}:
                width = widths.pop()
                listing.clearCodeUnits(data.getAddress(), data.getAddress().add(max(width, data.getLength()) - 1), False)
                listing.createData(data.getAddress(), Undefined.getUndefinedDataType(width))
                madeVolatile += 1
    for block in memory.getBlocks():
        if ".split" in block.getName():
            block.setName("hunk04_bss_any_%x" % block.getStart().getOffset())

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

    # Ghidra's p-code for divs.w/divu.w always clears V and always writes the quotient: on a real 68000 an overflow
    # sets V and leaves the destination unchanged. A bvs/bvc right after a divide is therefore decompiled as never/always
    # taken, and its overflow path is dropped. Say so where it happens.
    OVERFLOW_NOTE = ("Overflow check: Ghidra models divs/divu without overflow (V always clear), so the decompiler drops"
                     " this branch's overflow path. On overflow the 68000 sets V and leaves the destination unchanged.")
    for instruction in listing.getInstructions(True):
        previous = instruction.getPrevious()
        if re.match(r"bv[sc]\.", str(instruction)) and previous is not None and str(previous).startswith("div") \
                and previous.getAddress().add(previous.getLength()) == instruction.getAddress():
            if listing.getComment(CodeUnit.PRE_COMMENT, instruction.getAddress()) != OVERFLOW_NOTE:
                listing.setComment(instruction.getAddress(), CodeUnit.PRE_COMMENT, OVERFLOW_NOTE)
                comments += 1

    # Data types: ShipData on every ship record of the default model table, Hotspot arrays on the click tables,
    # Commodity on the commodity table.
    from ghidra.program.model.data import ArrayDataType, CategoryPath
    memory = program.getMemory()
    types = program.getDataTypeManager()
    typeCategory = CategoryPath("/Frontier")

    def PutData(_at, _type):
        if listing.getDataAt(_at) is not None and listing.getDataAt(_at).getDataType().isEquivalent(_type):
            return 0
        listing.clearCodeUnits(_at, _at.add(_type.getLength() - 1), False)
        listing.createData(_at, _type)
        return 1

    shipData = types.getDataType(typeCategory, "ShipData")  # from FrontierTypes.txt
    commodity = types.getDataType(typeCategory, "Commodity")
    hotspot = types.getDataType(typeCategory, "Hotspot")
    typed = 0
    modelTable = space.getAddress(MODEL_TABLE)
    modelRecord = types.getDataType(typeCategory, "ModelRecord")
    starts = sorted(set(memory.getInt(modelTable.add(4 * entry)) for entry in range(MODEL_COUNT)) - set([0]))
    for index, offset in enumerate(starts):  # every header, unless the next one starts inside it
        if offset > 0 and (index + 1 == len(starts) or starts[index + 1] - offset >= modelRecord.getLength()):
            typed += PutData(modelTable.add(offset), modelRecord)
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
    typed += PutData(space.getAddress(COMMODITY_TABLE), ArrayDataType(commodity, 31, 8))
    labelAddress = dict((name, address) for address, size, kind, name in labels)
    for name, typeText, lineNumber in dataItems:  # DATA lines of FrontierTypes.txt
        if name not in labelAddress:
            raise ValueError("FrontierTypes.txt:%d: no label %s" % (lineNumber, name))
        typed += PutData(space.getAddress(labelAddress[name]), TypeNamed(typeText))

    # The text of a string ID at the call that prints it, as an end-of-line comment ("..." in quotes, codes shown as
    # in FrontierNotes ## Text). The ID is the last value written to the routine's ID register before the call in
    # the same straight run of code: move/moveq #imm, or the first word of a movem.w (d16,PC) record.
    STRING_CALLS = {"GetString": "D0", "GetStringWrapped": "D0", "DrawStringId": "D0", "DrawStringIdMode": "D0",
                    "DrawStringIdModeBoth": "D0", "Comms_ShowText": "D0", "Comms_AddMenuItem": "D0",
                    "Status_PostMessage": "D0", "Cockpit_ShowMessage": "D0", "Status_DrawTitle": "D0",
                    "Status_DrawText": "D0", "Options_DrawText": "D0", "Starport_TellPlayer": "D1"}
    # Module n = (ID >> 9) & $3F has its strings in ModXX_StringTable, XX = $0C + 8n; entry = ID - base (Mod1C: -1).
    STRING_TABLES = {}
    for name, address in labelAddress.items():
        tableName = re.match(r"^Mod([0-9A-F]{2})_StringTable$", name)
        if tableName and tableName.group(1) != "54":
            module = (int(tableName.group(1), 16) - 0x0C) // 8
            STRING_TABLES[module] = (address, 0x8000 + module * 0x200 + (1 if module == 2 else 0))

    def StringText(_id):
        if 0x4000 <= _id < 0x8000:
            table, entry = labelAddress["DefaultStrings4000"], _id - 0x4000
        elif _id >= 0x8000 and ((_id >> 9) & 0x3F) in STRING_TABLES:
            table, base = STRING_TABLES[(_id >> 9) & 0x3F]
            entry = _id - base
        else:
            return None
        if entry < 0 or entry >= (memory.getShort(space.getAddress(table)) // 2):
            return None
        at = table + memory.getShort(space.getAddress(table + 2 * entry))
        out = []
        while len(out) < 200:
            byte = memory.getByte(space.getAddress(at)) & 0xFF
            at += 1
            if byte == 0:
                break
            follow = [memory.getByte(space.getAddress(at + k)) & 0xFF for k in range(2)]
            if byte == 0xFF:
                out.append("{%02X%02X}" % (follow[0], follow[1]))
                at += 2
            elif byte == 0xFE:
                out.append("<at %d,%d>" % (follow[0] * 2, follow[1]))
                at += 2
            elif byte in (0xFD, 0x01):
                out.append("<col %d>" % (follow[0] * 2) if byte == 0xFD else "<c%d>" % follow[0])
                at += 1
            elif byte == 0x0D:
                out.append("\\n")
            elif 0x20 <= byte < 0x7B:
                out.append(chr(byte))
            else:
                out.append("<x%02X>" % byte)
        return "".join(out)

    def LoadedWord(_instruction, _register):
        text = str(_instruction)
        immediate = re.match(r"(?:move\.[wl]|moveq) #(-?0x[0-9a-f]+|-?\d+),%s[wb]?$" % _register, text)
        if immediate:
            return int(immediate.group(1), 0) & 0xFFFF
        record = re.match(r"movem\.w \((-?0x[0-9a-f]+),PC\),\{([^}]*)\}$", text)
        if record:
            loaded = sorted(record.group(2).split(), key=lambda r: (r[0] != "D", r))
            if _register in loaded:
                at = _instruction.getAddress().getOffset() + 4 + int(record.group(1), 16)
                return memory.getShort(space.getAddress(at + 2 * loaded.index(_register))) & 0xFFFF
        return None

    def Writes(_instruction, _register):
        text = str(_instruction)
        target = text.rsplit(",", 1)[-1] if "," in text else text.split()[-1]  # clr/swap/ext/neg: the only operand
        return re.match(r"^%s[wb]?$" % _register, target.strip()) is not None or \
            (text.startswith("movem") and "(SP)+" in text and _register in text) or \
            (text.startswith("movem") and ",PC)" in text and _register in text) or text.startswith("exg")

    stringNotes = 0
    for instruction in listing.getInstructions(True):
        if not instruction.getFlowType().isCall() or not str(instruction).startswith(("jsr", "bsr")):
            continue
        callees = [functions.getFunctionAt(r.getToAddress()) for r in instruction.getReferencesFrom()
                   if r.getReferenceType().isCall()]
        callee = next((c for c in callees if c is not None and c.getName() in STRING_CALLS), None)
        if callee is None:
            continue
        register, value, back = STRING_CALLS[callee.getName()], None, instruction.getPrevious()
        for _ in range(12):
            if back is None or back.getFlowType().isCall() or back.getFlowType().isJump() \
                    or back.getFlowType().isTerminal():
                break
            if Writes(back, register):
                value = LoadedWord(back, register)
                break
            if any(r.getReferenceType().isFlow() for r in references.getReferencesTo(back.getAddress())):
                break  # a branch target: the value may come from elsewhere
            back = back.getPrevious()
        text = StringText(value) if value is not None else None
        if text is None:
            continue
        note = '"%s"' % (text if len(text) <= 120 else text[:117] + "...")
        current = listing.getComment(CodeUnit.EOL_COMMENT, instruction.getAddress())
        if current is None or current.startswith('"'):
            if current != note:
                listing.setComment(instruction.getAddress(), CodeUnit.EOL_COMMENT, note)
                stringNotes += 1
    comments += stringNotes

    # Plate comments from FrontierPlates.txt: '@ <hunk:offset> <name>' starts a block that runs to the next '@'.
    plates = 0
    blocks = []
    for line in open(os.path.join(TOOLS, "FrontierPlates.txt"), encoding="utf-8").read().split("\n"):
        if line.startswith("@ "):
            blocks.append([line.split()[1], []])
        elif blocks:
            blocks[-1][1].append(line)
    for location, lines in blocks:
        hunkIndex, offset = HunkToElf.ParseLocation(location)
        at = space.getAddress(HunkToElf.HunkAddress(hunkIndex) + offset)
        text = "\n".join(lines).strip("\n")
        if listing.getComment(CodeUnit.PLATE_COMMENT, at) != text:
            listing.setComment(at, CodeUnit.PLATE_COMMENT, text)
            plates += 1

    from ghidra.app.cmd.function import CreateFunctionCmd
    from ghidra.util.task import TaskMonitor
    fixed = 0
    for entry in BODY_FIXUPS:
        at = space.getAddress(entry)
        function = functions.getFunctionAt(at)
        if function is None:
            continue
        before = function.getBody().getNumAddresses()
        for _ in range(8):
            inner = functions.getFunctionContaining(function.getBody().getMaxAddress().add(2))
            if inner is None or inner.getEntryPoint() == at or not DEFAULT.match(inner.getName()):
                break
            functions.removeFunction(inner.getEntryPoint())
        CreateFunctionCmd.fixupFunctionBody(program, function, TaskMonitor.DUMMY)
        fixed += 1 if function.getBody().getNumAddresses() != before else 0
finally:
    program.endTransaction(tx, True)

# Calling conventions. The game is hand-written assembly: a routine returns results in whatever registers suit it
# (D7, A6, ...), and many change D2-D7/A2-A4 without restoring them. The default __stdcall says every call preserves
# D2-D7/A2-A6, so the decompiler carried a caller's values across such calls and dropped code as unreachable. Each
# function gets the narrowest of three conventions that is true of it:
#   __stdcall           changes only D0/D1/A0/A1
#   __asmcall           may change D0-D7/A0-A4; preserves A5 (jump table) and A6 (Globals)
#   __asmcall_a5a6      may change everything but SP (the renderer and its 2D primitives, GetObjectA6, ...)
# A register is changed when some path from a return back to the entry meets a write to it, or a call that changes
# it, before a trusted restore from the stack. A restore is trusted when the register was unchanged where it was
# pushed, or when nothing in the function pushed it (GenerateSector reloads A3-A6 from its caller's save slot).
# A call whose target is unknown (module slots, callbacks) may change D0-D7/A0-A4: game code keeps A5/A6.
from ghidra.program.database import SpecExtension
REGISTERS = ["D%d" % n for n in range(8)] + ["A%d" % n for n in range(7)]
SCRATCH = set(["D0", "D1", "A0", "A1"])
NOT_A5_A6 = set(REGISTERS) - set(["A5", "A6"])
INVARIANT = {"A5": 0x0160001A, "A6": 0x01400114}
CONVENTIONS = (("__asmcall", ["A5", "A6", "SP"], sorted(NOT_A5_A6)),
               ("__asmcall_a5a6", ["SP"], REGISTERS))


def Prototype(_name, _unaffected, _killed):
    registers = lambda _list: "".join('<register name="%s"/>' % r for r in _list)
    return ('<prototype name="%s" extrapop="4" stackshift="4"><input><pentry minsize="1" maxsize="500" align="4">'
            '<addr offset="4" space="stack"/></pentry></input><output><pentry minsize="1" maxsize="4">'
            '<register name="D0"/></pentry><pentry minsize="5" maxsize="8"><addr space="join" piece1="D0" piece2="D1"/>'
            '</pentry></output><unaffected>%s</unaffected><killedbycall>%s</killedbycall></prototype>'
            % (_name, registers(_unaffected), registers(_killed)))


extension = SpecExtension(program)
known = [m.getName() for m in program.getCompilerSpec().getCallingConventions()]
tx = program.startTransaction("Calling-convention prototypes")
try:
    for name, unaffected, killed in CONVENTIONS:
        if name not in known:
            extension.addReplaceCompilerSpecExtension(Prototype(name, unaffected, killed), TaskMonitor.DUMMY)
finally:
    program.endTransaction(tx, True)

language = program.getLanguage()
flowRefs = program.getReferenceManager()

# Routines that reload SP from MainLoopStack (Globals+$388E, saved by Main) abandon the caller's stack and resume the
# main loop: they never return. A path through a call to one of them is dead.
MAIN_LOOP_STACK = 0x014039A2
noReturn = set()
tx = program.startTransaction("No-return routines")
try:
    # From the operand text, not from references: those exist only where analysis ran after the A6 context was set.
    reload = re.compile(r"\((0x%x,A6|0x%08x\)\.l)\),SP$" % (MAIN_LOOP_STACK - A6_BASE, MAIN_LOOP_STACK))
    for user in listing.getInstructions(True):
        owner = functions.getFunctionContaining(user.getAddress())
        if owner is not None and reload.search(str(user)):
            noReturn.add(owner.getEntryPoint())
            if not owner.hasNoReturn():
                owner.setNoReturn(True)
    # Ghidra's Non-Returning Functions analysis sometimes guesses wrong (Cockpit_SelectView on one fresh import). Any
    # other routine flagged no-return that holds a return instruction does return: clear the flag, make its calls
    # plain calls again, and disassemble what follows them.
    from ghidra.program.model.listing import FlowOverride
    for function in list(functions.getFunctions(True)):
        entry = function.getEntryPoint()
        if not function.hasNoReturn() or entry in noReturn:
            continue
        if function.isThunk() and function.getThunkedFunction(True).getEntryPoint() in noReturn:
            continue
        if not any(re.match(r"(rts|rte|rtr|rtd)\b", str(i)) and i.getFlowOverride() == FlowOverride.NONE
                   for i in listing.getInstructions(function.getBody(), True)):
            continue
        function.setNoReturn(False)
        repaired += 1
        for reference in list(flowRefs.getReferencesTo(entry)):
            user = listing.getInstructionAt(reference.getFromAddress())
            if user is None or not reference.getReferenceType().isCall() or not re.match(r"(jsr|bsr)", str(user)) \
                    or user.getFlowOverride() != FlowOverride.CALL_RETURN:
                continue
            user.setFlowOverride(FlowOverride.NONE)
            after = user.getFallThrough()
            if after is not None and listing.getInstructionAt(after) is None:
                disassemble(after)
            owner = functions.getFunctionContaining(user.getAddress())
            if owner is not None:
                CreateFunctionCmd.fixupFunctionBody(program, owner, TaskMonitor.DUMMY)
finally:
    program.endTransaction(tx, True)


def RegisterList(_text):
    braces = re.search(r"\{([^}]*)\}", _text)
    return set(t.rstrip("wbl") for t in (braces.group(1).split() if braces else [])) & set(REGISTERS)


RELOADS = set()


def Effects(_instruction):
    """(pushed, restored, written, callees): callees holds function entries, None for an unknown target."""
    text = str(_instruction)
    if text.startswith("movem") and re.search(r",(-\(SP\)|\(SP\)|\(-?0x[0-9a-f]+, ?SP\))$", text):
        return RegisterList(text), set(), set(), []
    if text.startswith("movem") and re.search(r" (\(SP\)\+?|\(-?0x[0-9a-f]+, ?SP\)),", text):  # (SP): read back, kept
        return set(), RegisterList(text), set(), []
    single = re.match(r"move\.l ([DA][0-7]),(-\(SP\)|\(SP\)|\(-?0x[0-9a-f]+,SP\))$", text)
    if single:
        return set([single.group(1)]), set(), set(), []
    single = re.match(r"movea?\.l (\(SP\)\+?|\(-?0x[0-9a-f]+,SP\)),([DA][0-7])$", text)
    if single:
        return set(), set([single.group(2)]), set(), []
    reload = re.match(r"(lea|movea\.l) \(?#?(0x[0-9a-f]+)\)?(\.l)?,(A[56])$", text)
    if reload and INVARIANT[reload.group(4)] == int(reload.group(2), 16):
        RELOADS.add(_instruction.getAddress())  # re-establishes the invariant: as good as a restore
        return set(), set([reload.group(4)]), set(), []
    written = set()
    for op in _instruction.getPcode():
        output = op.getOutput()
        if output is not None and output.isRegister():
            register = language.getRegister(output.getAddress(), output.getSize())
            if register is not None and register.getBaseRegister().getName() in REGISTERS:
                written.add(register.getBaseRegister().getName())
    callees = []
    if _instruction.getFlowType().isCall() or _instruction.getFlowOverride() == FlowOverride.CALL_RETURN:
        for reference in _instruction.getReferencesFrom():
            if reference.getReferenceType().isCall() and functions.getFunctionAt(reference.getToAddress()):
                callees.append(reference.getToAddress())
        if not callees and _instruction.getFlowType().isComputed():
            callees.append(None)
    return set(), set(), written, callees


graphs = {}
LEAVES = {}  # instruction -> entries it leaves to; counts only where a walk starts, not on a fall-through past it
for function in functions.getFunctions(True):
    body = function.getBody()
    nodes, exits = {}, []
    for instruction in listing.getInstructions(body, True):
        at = instruction.getAddress()
        before = []
        fallFrom = instruction.getFallFrom()
        if fallFrom is not None and body.contains(fallFrom):
            before.append(fallFrom)
        for reference in flowRefs.getReferencesTo(at):
            kind = reference.getReferenceType()
            if kind.isFlow() and not kind.isCall() and body.contains(reference.getFromAddress()):
                before.append(reference.getFromAddress())
        effects = Effects(instruction)
        flow = instruction.getFlowType()
        exit = flow.isTerminal() or instruction.getFlowOverride() == FlowOverride.CALL_RETURN
        for reference in instruction.getReferencesFrom():
            target = reference.getToAddress()
            owner = functions.getFunctionContaining(target)
            if reference.getReferenceType().isJump() and not body.contains(target) and owner is not None:
                LEAVES.setdefault(at, []).append(owner.getEntryPoint())  # into another function (a thunk, a shared tail)
                exit = True
        fallThrough = instruction.getFallThrough()
        if fallThrough is not None and not body.contains(fallThrough) and functions.getFunctionContaining(fallThrough):
            LEAVES.setdefault(at, []).append(functions.getFunctionContaining(fallThrough).getEntryPoint())  # runs on
            exit = True
        nodes[at] = (effects, before)
        if exit:
            exits.append(at)
    graphs[function.getEntryPoint()] = (nodes, exits)


def Changes(_entry, _start, _register, _clobber, _trustRestores, _includeStart, _entryValid=True, _leaves=True):
    """True when some backward path from _start meets a change of _register before a trusted restore or the entry
    (or reaches the entry, when the register does not hold its invariant there)."""
    nodes, _ = graphs[_entry]
    seen, pending = set(), [(_start, _includeStart, _leaves)]
    while pending:
        at, include, leaving = pending.pop()
        if at in seen and include:
            continue
        if include:
            seen.add(at)
        if at not in nodes:
            continue
        (pushed, restored, written, callees), before = nodes[at]
        if include and leaving and at in LEAVES:
            if any(callee in noReturn for callee in LEAVES[at]):
                continue
            for callee in LEAVES[at]:
                if _register in _clobber.get(callee, set()):
                    return True
        if include:
            if _register in restored:
                if _trustRestores or at in RELOADS:
                    continue
                return True
            if _register in written:
                return True
            if any(callee in noReturn for callee in callees):
                continue  # nothing after a call that never returns reaches this exit
            for callee in callees:
                if _register in (NOT_A5_A6 if callee is None else _clobber.get(callee, set())):
                    return True
        if at == _entry:
            if not _entryValid:
                return True
            continue
        for previous in before:
            pending.append((previous, True, False))
    return False


clobber = dict((entry, set()) for entry in graphs)
grown = True
while grown:  # the sets only grow, so this ends
    grown = False
    for entry, (nodes, exits) in graphs.items():
        if entry in noReturn:
            continue
        result = set()
        for register in REGISTERS:
            pushes = [at for at, (effects, before) in nodes.items() if register in effects[0]]
            trusted = not any(Changes(entry, at, register, clobber, True, False) for at in pushes)
            if any(Changes(entry, at, register, clobber, trusted, True) for at in exits):
                result.add(register)
        if result != clobber[entry]:
            clobber[entry] = result
            grown = True

tx = program.startTransaction("Calling conventions")
conventionsSet = 0
try:
    for entry, changed in clobber.items():
        if changed & set(["A5", "A6"]):
            wanted = "__asmcall_a5a6"
        elif changed - SCRATCH:
            wanted = "__asmcall"
        else:
            wanted = "__stdcall"
        function = functions.getFunctionAt(entry)
        if function.isThunk():
            continue  # shares the convention of the function it jumps to
        if function.getCallingConventionName() != wanted:
            function.setCallingConvention(wanted)
            conventionsSet += 1
finally:
    program.endTransaction(tx, True)

# Where A5 and A6 do not hold the jump table and Globals: the renderer (NO_A5_A6_RANGES), the draw-list handlers,
# whose polygon nodes set A6 to an edge buffer on the stack for the nodes after them, and every function some call
# site reaches with the register changed. At each instruction some path reaches with the register changed, drop the
# context and the references its operands made from it.
unheld = 0
unheldSites = 0
unheldCalls = []
unheldPlan = []
DRY_RUN = globals().get("DRY_RUN", False)  # set by a caller to list what would be dropped
entryInvalid = {}
for register in ("A5", "A6"):
    invalidEntries = set()
    for entry in graphs:
        offset = entry.getOffset()
        if (offset - 0x01000000) >> 20 == 0 or DRAW_LIST_HANDLERS[0] <= offset <= DRAW_LIST_HANDLERS[1] \
                or any(low <= offset <= high for low, high in NO_A5_A6_RANGES):
            invalidEntries.add(entry)
    callSites = {}
    for entry, (nodes, exits) in graphs.items():
        for at, (effects, before) in nodes.items():
            for callee in effects[3] + LEAVES.get(at, []):
                if callee is not None:
                    callSites.setdefault(callee, []).append((entry, at, callee in effects[3]))
    grown = True
    while grown:  # only grows
        grown = False
        for entry in graphs:
            if entry in invalidEntries:
                continue
            for caller, at, isCall in callSites.get(entry, []):
                if Changes(caller, at, register, clobber, caller not in invalidEntries, not isCall,
                           caller not in invalidEntries, False):
                    invalidEntries.add(entry)
                    grown = True
                    break
    entryInvalid[register] = invalidEntries

tx = program.startTransaction("A5/A6 where they hold")
try:
    context = program.getProgramContext()
    pattern = {"A5": re.compile(r"[(,\[-]A5[)+,\]]|^A5$"), "A6": re.compile(r"[(,\[-]A6[)+,\]]|^A6$")}
    for entry, (nodes, exits) in graphs.items():
        for at in nodes:
            instruction = listing.getInstructionAt(at)
            for register in ("A5", "A6"):
                operands = [operand for operand in range(instruction.getNumOperands())
                            if pattern[register].search(instruction.getDefaultOperandRepresentation(operand))]
                if not operands:
                    continue
                valid = entry not in entryInvalid[register]
                if not Changes(entry, at, register, clobber, valid, False, valid):
                    continue
                if context.getValue(context.getRegister(register), at, False) is not None:
                    if not DRY_RUN:
                        context.remove(at, at, context.getRegister(register))
                    unheldSites += 1  # set again with the rest at the top of every run, so a site count
                for operand in operands:
                    for reference in instruction.getOperandReferences(operand):
                        if reference.getReferenceType().isFlow():
                            unheldCalls.append(str(at))
                        elif reference.isStackReference():
                            continue  # the register was set from SP, and Ghidra followed it: right
                        else:
                            unheldPlan.append((str(at), register, str(instruction), str(reference.getToAddress())))
                            if not DRY_RUN:
                                references.delete(reference)
                            unheld += 1
finally:
    program.endTransaction(tx, True)
if unheldCalls:
    print("A5/A6 changed at calls through them, left as they are: %s" % sorted(set(unheldCalls)))

tx = program.startTransaction("Signatures")
try:
    byName = {}
    for function in functions.getFunctions(True):
        byName[function.getName()] = function
    for name, result, arguments, lineNumber in signatures:
        function = byName.get(name)
        if function is None:
            raise ValueError("FrontierTypes.txt:%d: no function %s" % (lineNumber, name))
        if result == "void":
            returned = ReturnParameterImpl(VoidDataType.dataType, program)
        else:
            register, typeText = result.split(":", 1)
            returned = ReturnParameterImpl(TypeNamed(typeText), Storage(register, TypeNamed(typeText)), program)
        parameters = []
        for argument in arguments:
            register, typeText, argumentName = argument.split(":")
            dataType = TypeNamed(typeText)
            parameters.append(ParameterImpl("_" + argumentName, dataType, Storage(register, dataType), program,
                                            SourceType.USER_DEFINED))
        wanted = (str(returned.getVariableStorage()), returned.getDataType().getName(),
                  [(p.getName(), str(p.getVariableStorage()), p.getDataType().getName()) for p in parameters])
        current = (str(function.getReturn().getVariableStorage()), function.getReturn().getDataType().getName(),
                   [(p.getName(), str(p.getVariableStorage()), p.getDataType().getName()) for p in function.getParameters()])
        if not function.hasCustomVariableStorage() or wanted != current:
            from java.util import ArrayList
            function.updateFunction(function.getCallingConventionName(), returned, ArrayList(parameters),
                                    FunctionUpdateType.CUSTOM_STORAGE, True, SourceType.USER_DEFINED)
            signaturesSet += 1
finally:
    program.endTransaction(tx, True)

print("labels in file: %d, labels created: %d, functions renamed: %d, functions created: %d, A5 call overrides: %d,"
      " comments set: %d, plates set: %d, bodies fixed: %d, data typed: %d, A5/A6 references dropped: %d,"
      " functions discovered: %d, flows repaired: %d, wrong computed references deleted: %d, volatile ranges made: %d,"
      " stray functions removed: %d, thunks made: %d, tail calls: %d, calling conventions set: %d, A5/A6 references dropped where they do not hold: %d (context dropped at %d), types changed: %d, signatures set: %d"
      % (len(labels), created, renamed, newFunctions, overrides, comments, plates, fixed, typed, unassumed, discovered,
         repaired, guesses, madeVolatile, strayFunctions, thunksMade, conditionalTails, conventionsSet, unheld, unheldSites, typesChanged,
         signaturesSet))
