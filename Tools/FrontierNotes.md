# Frontier: Elite II (CD32 1.10): analysis notes

What the Ghidra analysis of `Binary/Frontier` has established. The names here are the ones in
`Tools/FrontierLabels.txt`, which `Tools/HunkToElf.py` builds into `Binary/Frontier.elf` and
`Tools/ApplyFrontierLabels.py` applies to an existing Ghidra project. Addresses are as loaded:
hunk *N*, offset *X* is `0x01000000 + (N << 20) + X`, written `HN:X` below.

This is a map of the program for reading it in Ghidra: what each part does and how they connect.
It is not a reimplementation.

## Layout

| Hunk | Contents |
|---|---|
| 0 | Startup stub: Workbench/CLI check, then `jmp Main` |
| 1 | Copper lists, pointer sprite (chip) |
| 2 | Two 320x200x4 screen buffers, 32000 bytes each (chip BSS) |
| 3 | Sound driver and 8-bit samples (chip) |
| 4 | Globals (BSS). `A6 = Globals = H4:114` throughout the game |
| 5 | Engine: maths, 3D, drawing, text, objects, OS interface, `Main`, the default model table at `H5:4` |
| 6 | The `A5` jump table at `H6:1A` (147 six-byte `jmp abs.l` entries) and module plumbing |
| 7–12 | The 18 position-independent modules |

## Registers

`A6` = Globals and `A5` = jump table are loaded once in `Main` and never change. The apply script
tells Ghidra both values. It also adds a call reference from every `jsr (n,A5)` to the routine
behind that table entry, so the decompiler shows direct calls. Most routines take their arguments in
registers (`D0`–`D7`, `A0`–`A1`) and return in them, so expect `in_D0w`-style variables.

Three places break the rule:

- **The 3D renderer**, `H5:21FAA`–`H5:270DF` (`DrawObject` to `RenderModel`). There A6 is an object
  record or a render frame (`link A6,-$DC`) and A5 walks model data.
- **The draw-list handlers** (`RenderNode_*`). They run one after another with whatever A5 and A6 the
  node before left behind. `BeginPolygon` and `BeginComplexPolygon` pop their return address into A5
  and point A6 at an edge buffer they allocate on the stack. `AddPolygonEdge`'s `(0xE70,A6)` is an
  offset into that buffer, not `Globals+$E70`.
- **Any routine some caller reaches with the register changed.** Examples: `Cockpit_StartJump` builds
  an object on the stack and sets `A6 = SP`, `GetObjectA6` returns an object in A6, and
  `CloseInputDevice` loads a library base.

The apply script finds all of these by dataflow over the whole call graph. It drops the A5/A6 value,
and every memory reference it produced, at each instruction where some path can reach it with the
register changed. Stack references stay: there Ghidra followed `A6 = SP` correctly.

**A Ghidra quirk.** For `movem` with a `(d8,PC,Xn)` source, Ghidra shows the table 2 bytes too low.
The base is the extension word, at instruction + 4. `CrimeTable` and the `ShapeOp_19`/`1C` tables are
labelled at the corrected address. Plain `move` with the same mode is shown correctly.

**Jump tables.** Ghidra cannot follow a `jmp (d8,PC,Dn)` after a word-table lookup, so the code
behind such a table is never disassembled. The apply script disassembles the targets of the tables
in `JUMP_TABLES` and writes them as switches (see *The Ghidra project* below).

## Main

1. **Init.** Screen pointers, `TakeOverSystem` (libraries, view, blitter, copper, interrupts),
   `InitModuleTable`, music 9.
2. **Intro.** Calls `Intro_Run` (Mod4C slot 7) and `Intro_Draw` (slot 4) each frame. The intro is a
   timeline keyed on `GameTimeLo`. It ends on keys `1`–`5` (the start-position choices) or when
   `GameTimeLo` passes `$9C2333`.
3. **Game loop**, until the quit flags are set. Each pass does the following:
   - adds the accumulated ticks to the 64-bit `GameTime`;
   - sends event `$15` when it reaches `NextEventTime`;
   - on a new day sends event `$0F`, plus `$10` every seventh day;
   - then calls `UpdateAllObjects`, `DispatchHotkey`, `UpdateModules` and `ResetObjectScreenPositions`;
   - draws the frame: `DrawRenderList`, `DrawModules`, `SwapScreenBuffers`, `WaitFrame`.

   `WaitFrame` allows one frame per two vertical blanks.
4. **Exit.** `RestoreSystem`, then return to AmigaOS.

### Time

`GameTimeHi` counts days and `GameTimeLo` is the fraction of a day: 2^32 = one day, so one second is
`$C22E` = 49710 ticks. `InitGameState` starts the clock at day `$11D5A0` plus half a day, which is
noon in the year 3200.

## Modules

There are 18 modules at `ModuleTable + 8n` (`Globals + $0C + 8n`). Each entry is
`{header pointer, copy of the header long}`. A module is a 4-byte header followed by up to 12
four-byte slots, each a `bra.w` or `rts`.

**Header bytes**

| Byte | Meaning |
|---|---|
| 0 | Hotkey: `DispatchHotkey` sends the key to that module's slot 1 |
| 1 | Event mask: bit 0 = per-second tick (slot 10), bit 2 = object-removed calls (slot 11); other bits pick events, see below |
| 2 | Non-zero: call slot 3 every frame |
| 3 | Non-zero: call slot 4 (draw) every frame |

Bytes 2 and 3 are read from the copy in `ModuleTable`. Screens switch them on when activated and off when
closed, so only the current screen is updated and drawn.

**Slots**

| Slot | Called by | Purpose |
|---|---|---|
| 0 | `InitModuleTable`, `InitGameState` (D0 = phase 0–4) | init/reset |
| 1 | `DispatchHotkey` | activate (hotkey pressed) |
| 2 | `BroadcastModuleEvent` | event, D0 = event number |
| 3 | `UpdateModules` | per-frame update |
| 4 | `DrawModules` | per-frame draw |
| 5 | `UpdateAllObjects` | update one object the module controls (object byte `+$5E` = module number) |
| 7 | other modules, `jsr $20(a4)` | service entry point, D0 = command (for example `Hyperspace_Service`, `Comms_ShowMessage`) |
| 8 | `SetActiveModule` | screen notification: D0 = 0, negative, or the module taking over |
| 9 | `GetString` | string lookup for IDs `$8000 | n<<9 | index` |
| 10 | `UpdateModules` | tick, D0 = whole game seconds elapsed |
| 11 | `RemoveObjectNotify`, `DamageObject` | an object is being removed (modules with mask bit 2: Mod24, Mod64) |

**Events**

`BroadcastModuleEvent(D0)` calls slot 2 of each module whose mask has the matching bit:

| Event | Mask bit | Sent when |
|---|---|---|
| `$0F` | 3 | new day |
| `$10` | 4 | every seventh day |
| `$17` | 5 | the ship's mass or fuel changed (mining, `DamageObject`) |
| `$12` | 6 | the same, on leaving the starport screen |
| any other | 1 | see below |

The events on mask bit 1:

| Event | Sent when |
|---|---|
| `1` | a hyperspace jump begins (Mod8C) |
| `2` | arrival in a new system |
| `3` | the game is (re)started |
| `4` | a saved game has been loaded (Mod5C, after `$13`) |
| `5` | the player docked |
| `$0B` | an object moved into another reference frame (tentative) |
| `$11` | cargo was jettisoned |
| `$13` | the current system's objects are about to be replaced (before arrival or a load) |
| `$14` | a mis-jump (Mod8C, D1 = outcome) |
| `$15` | `GameTime` reached `NextEventTime` |
| `$16` | the ship's mass or fuel changed |
| `$19` | the contract list changed (Mod7C) |

Who reacts to what:

| Event | Reaction |
|---|---|
| `$11`, `$12`, `$16`, `$17` | The ship's mass changed, so the cockpit asks `Hyperspace_Service` for the jump range again. |
| `$11` | Mod84 also records it as unlawful dumping. |
| `5` (docking) | Mod84 may search the hold for restricted goods. The cockpit swaps an escape capsule for an Eagle. |
| `$10` (weekly) | Mod7C deducts the weekly payments from `Cash`, and every mining machine's hopper fills by one unit. |
| `1` | Mod64 notes which ships follow the player: hit ships, pirates near it, and ships whose hyperspace cloud leads to the same system. Mod84 resets its police state. |
| `$13` | Mod64 keeps those followers when the object slots are cleared. |
| `2` | Mod64 brings the followers in, then `Traffic_Populate` fills the system. Mod94 respawns mining machines. |

**Screens.** `SetActiveModule(D0 = 8n)` switches screens, using `$10`, `$18`, `$28`, `$50`, `$60` or
`$70`.

| # | Module | Hotkey | Role |
|---|---|---|---|
| 0 | Mod0C | | System descriptions |
| 1 | Mod14 | | Default object controller (slot 5: flight/orbit step, timers) |
| 2 | Mod1C | F2 | Galaxy: star systems, galactic map; slot 7 = system at coordinates |
| 3 | Mod24 | F1 | Cockpit and flight display |
| 4 | Mod2C | | 3D view and the console panel |
| 5 | Mod34 | (F2) | Navigation, autopilot |
| 6 | Mod3C | | Per-system attributes: special-systems table, else bands by distance from a centre |
| 7 | Mod44 | | Commodities (31) |
| 8 | Mod4C | | Intro sequence |
| 9 | Mod54 | | Generated text (names) |
| 10 | Mod5C | `$FE` | Preferences, load/save (disk and CD32 NVRAM) |
| 11 | Mod64 | | NPC traffic: spawns ships on entering a system |
| 12 | Mod6C | F4 | Comms, starport services (465 strings) |
| 13 | Mod74 | | Portrait: a face built from bitmap parts chosen by a seed, for Mod6C's contacts |
| 14 | Mod7C | F3 | Status screens, game over |
| 15 | Mod84 | | Law: crimes and fines |
| 16 | Mod8C | `h` | Hyperspace: jump and arrival, fuel check and burn, the last three systems |
| 17 | Mod94 | | Mining and prospecting |

## Text

Strings are referenced by 16-bit IDs:

| ID range | Source |
|---|---|
| below `$3000` | `CoreStrings` |
| `$3000`–`$3FFF` | Generated by code (numbers, names) through `GeneratedStringTable` |
| `$4000`–`$7FFF` | The table at `StringTable4000Ptr`, normally `DefaultStrings4000`: galactic map labels, ship names, then text painted on models (signs, adverts, clock numerals) |
| `$8000` and up | Module *n* = `(id & $7FFF) >> 9`; its slot 9 looks the string up |

Tables are word offsets from the table start. In a string:

- `$FF hi lo` inserts string `hi:lo`;
- `$FD` and `$FE` introduce layout codes;
- `$0D` is a newline;
- `$01 n` appears to set colour *n*.

Routines:

| Routine | Does |
|---|---|
| `GetString` | expands the string |
| `GetStringWrapped` | expands it and wraps to D7 pixels |
| `DrawText` | draws text with a drop shadow |
| `DrawStringId` | `GetStringWrapped` into `TextBuffer`, then `DrawText` |
| `DrawTextMode` | draws with a chosen plot routine |
| `FormatNumber` | number to decimal text |
| `ParseNumber` | decimal text to number |
| `InputText` | line editor |

## Display

**Mode.** 320x200, 4 bitplanes, lowres, plane stride 8000 bytes, 40 bytes per row.

**Two parts.**

| Part | Lines | Palette |
|---|---|---|
| 3D view | 0–167 | `PaletteNext` |
| Console panel | 168–199 | `ConsolePalette`, set by `SetConsolePalette` |

The copper interrupt at line `$D3` and the two copper lists in hunk 1 split them.

**Colour.** 3D drawing asks for colours through `AllocDynamicColour`. `BuildFramePalette` then fits
that frame's colours into the hardware palette. The preferences offer 512 or 4096 colours.

**Drawing routines.**

| Routine | Does |
|---|---|
| `ClearView` | 168 lines, by blitter |
| `ClearScreen` | all 200 lines |
| `DrawBitmap` | `{width words, height, 4 planes}` at D0, D1 |
| `DrawLineClipped` / `DrawLine` | line, clipped to 320x168 |
| `DrawDisc` | filled circle |
| `ProjectToScreen` | x = D0/z + 160, y = 84 − D1/z |
| `CopyConsole0To1` | copies the console panel between buffers |
| `SwapScreenBuffers` | swaps buffer, palette and copper list |

**Blitter.** `BlitterBusy` is non-zero while a queued blit runs, and many routines spin on it.
`GrabBlitter`/`ReleaseBlitter` wrap `OwnBlitter`/`DisownBlitter` and the blitter interrupt.

## Input

| Routine | Does |
|---|---|
| `GetKey` | returns a key code through one of two keymaps |
| `PostKey` | pushes a key back |
| `GetMouse` | D0 = x, D1 = y, D2 = buttons |

Clickable regions are 5-word `Hotspot` records `{x1, y1, x2, y2, key}` in `HotspotList`, ended by a
negative word. When the player clicks inside one, `GetKey` returns its key: codes `$80` and up for
icons. Functions: `AddHotspots`, `AddDefaultHotspots`, `AddHotspotCentred`, `RemoveHotspot`,
`ClearHotspots`.

## Objects

Ships, stations, planets, missiles and cargo live in 115 slots. `ObjectAreaPtr` (usually also in A4)
points at one flags byte per slot, followed by the records. `ObjectOffsetTable` gives each record's
offset, and `GetObjectA0`/`GetObjectA1` turn a slot number into a pointer.

**Slot flags**

| Bit | Value | Meaning |
|---|---|---|
| 0 | `$01` | Updated by `UpdateAllObjects` |
| 3 | `$08` | Drawn by `DrawAllObjects` |
| 5 | `$20` | Temporary: freed by `ClearTemporaryObjects`, reused by `FindFreeObjectSlot` |
| 6 | `$40` | Reset by `ResetObjectScreenPositions` |

**Record fields read so far**

| Offset | Field |
|---|---|
| `+$2C..+$43` | position: three 64-bit values (low longs at `$2C/$30/$34`, high at `$38/$3C/$40`) |
| `+$44` | parent object slot (frame of reference) |
| `+$5A` | model (table entry × 2) |
| `+$5D` | own slot |
| `+$5E` | controller module number |
| `+$60/+$61` | update interval / countdown in frames |
| `+$6E/+$70` | screen x/y |
| `+$7E/+$82` | time stamp |
| `+$8A..+$8E` | velocity |
| `+$8C..+$90` | thrust, clamped by `+$92..+$9C` (from the ship data) |
| `+$9E` | flags (long) |
| `+$A7` | gun mounts |
| `+$A8+n` | weapon type on mount *n* |
| `+$AB+n` | missile pylons |
| `+$B4/+$B6` | shields / maximum shields (`DamageObject` takes from shields first) |
| `+$B8` | hull strength (hull mass × 4) |
| `+$EA` | free capacity |
| `+$EC/+$EE` | `-5` marks a wanted ship whose bounty is `+$EE`; the player is paid `+$EE` × 10 tenths |
| `+$F2` | fuel in the drive (`BurnFuel` refills it from cargo hydrogen) |

**Routines:** `SpawnObject`, `FreeObject`, `CopyObject`, `ObjectMoveBy`, `ObjectIntegrateVelocity`,
`SetObjectThrustClamped`, `ForEachObject`, `ForEachOnScreenObject`, `RemoveObject`, `DamageObject`,
`FireWeapon` and `LaunchMissile` (the last two tentative).

## 3D models

**Table.** `DefaultModelTable` (`H5:4`) holds 290 long offsets from the table start. The intro swaps
in its own tables with `SetTables`; `SetDefaultTables` restores them.

**Model record**

| Offset | Field |
|---|---|
| `+$0A/+$0C` | scale exponents |
| `+$16/+$18` | size |
| `+$1A` | offset to an optional flag byte |
| `+$1C` | offset to the `ShipData` record, or 0 |

**`ShipData` record**

| Offset | Field |
|---|---|
| `+$00` | forward thrust; ÷ 54 = acceleration in Earth g |
| `+$02` | reverse thrust (negative) |
| `+$04` | gun mountings (low nibble) |
| `+$06` | fully laden mass in tonnes; × 4 = hull strength; hyperspace range and fuel use it |
| `+$08` | internal capacity without the drive |
| `+$0A` | price ÷ 1000, in `Cash` units |
| `+$0C` | size: sets the camera distance when the ship is shown |
| `+$0E` | name string ID in the `$4000` table |
| `+$10` | crew |
| `+$12` | missile pylons |
| `+$14` | drive: low byte = class; negative means fitted as standard, with its mass from `DriveMassTable` |
| `+$16` | added to `CombatRatingPoints` when the player destroys one |

The shipyard's ship page (string `$98FC`/`$98FD`) prints exactly these fields, which is where the
names come from. Part exchange is 95% of the ship's price plus the difference between its drive and
the standard one (`DrivePriceTable`).

The 41 records that have a name are labelled `Model_<name>`: mines, missiles, the escape capsule,
the shuttle and lifter, and the fighters and traders from the Eagle to the Lynx Bulk Carrier. Each
has a `ShipData` type applied.

### Shape commands

`RenderModel` takes A5 = model record. The record starts with a header:

| Offset | Field |
|---|---|
| `+$00` | offset to the command list |
| `+$02` | offset to the vertex list |
| `+$04` | bytes of vertex cache to reserve on the stack (32 bytes a vertex) |
| `+$06` | offset to the normal list |
| `+$08` | bytes of normal cache |
| `+$0A` | scale exponent |

`ShapeInterpreter` reads 16-bit command words until opcode 0. The low 5 bits select a handler from
`ShapeOpTable`, and the upper 11 bits are operands, usually a colour: 12-bit RGB, with bit 4 meaning
"add the lighting base colour". Further operands follow in the command stream.

- **Vertices.** They are transformed and projected on first use (`ProjectVertex`) and cached for the
  frame. Indices come in mirror pairs: index XOR 1 is the same point reflected, which is how the
  opcodes `07` and `08` draw the other half of a symmetric ship.
- **Normals.** They are evaluated on demand (`EvaluateNormal`). A primitive whose normal faces away is
  skipped.
- **Variable operands.** These are 9 bits wide. Bit 8 clear means a constant. Bit 8 set means a word
  of the object record (`+$72` + index) or, with bit 7, a word of the render frame. That lets a model's
  appearance depend on the object's state.

Each `ShapeOp_XX` entry only fetches its operands and falls into a `Shape_*` body that other opcodes
also call with the operands in registers (`Shape_Line`, `Shape_Triangle`, …).

| Op | Name | Does |
|---|---|---|
| `00` | End | returns from the interpreter |
| `01` | Circle | vertex and variable radius → glow, disc, or a polygon of four Bézier edges when large (`EmitCircle`) |
| `02` | Line | two vertices |
| `03` | Triangle | normal and three vertices, culled by the normal |
| `04` | Quad | normal and four vertices; becomes a general polygon when clipped |
| `05` | Polygon | normal-culled polygon whose edge list length is in the command word |
| `06` | Unsorted | opens or closes a sequence: the primitives in between draw in command order, as one sorted node |
| `07`, `08` | TriangleMirror, QuadMirror | `03`/`04` with mirrored vertices |
| `09` | ThickLine | two vertices and a width: a polygon. When thin it is a line; seen end-on, a glowing disc. |
| `0A` | Text | a string drawn in 3D through the interpreter: the signs and adverts in the `$4000` table |
| `0B`, `0C` | LodSkip | skip by distance against a threshold scaled by the detail setting (skip size in the upper bits, 0 = end) |
| `0D`/`1D` | Calc | variable = variable *op* operand: add, subtract, multiply, divide, shift right, shift left |
| `0E` | SubModel | renders another model at a vertex |
| `0F` | Sound | sound effect, volume from distance |
| `10` | Cylinder | two vertices, each with a radius and an axis normal: an open cylinder or cone outlined by two ellipses |
| `11` | CappedCylinder | as `10`, plus a colour for each end, filled when that end faces the camera |
| `12` | Label | a flat text node at a vertex, with the string from object `+$76` |
| `13`, `14` | SkipIfBitClear, SkipIfBitSet | test bit *n* of a variable operand |
| `15` | SubTree | opens or closes a nested depth-sorted tree, sorted into its parent by a vertex's depth |
| `16` | Curve | a Bézier curve line from four control points |
| `17` | SkipBySize | skip by the on-screen distance between two vertices |
| `18` | Points | a list of points drawn as pixels, small blobs or discs |
| `19` | Rotate | rotates two axes of the working matrix by an angle; negative resets it |
| `1A` | SelectColour | picks the base colour from seven inline words by a variable |
| `1B` | SubModelVar | `0E` with the model number from a variable |
| `1C` | SetAxes | working matrix = object matrix with axes permuted or negated |
| `1E` | VertexBank | ≥ 0: moves the vertex base by a constant or variable count (animation frames). `-$7FF`: draws the bodies listed at object `+$7A` as a circle, orbit line and name (system map, tentative). Other negatives restore the saved axes. |
| `1F` | Planet | one vertex and a radius: a sphere of curved multi-colour polygons, detail level from `H4:332` (planets, tentative) |

### Render tree

Primitives become nodes in a binary tree keyed by depth (`InsertRenderNode`: `+0` key, `+4` smaller
keys, `+8` larger keys, then the node). `DrawRenderList` walks it largest key first: painter's
algorithm, no depth buffer.

**Node types.** A node's type word is an offset from `RenderNode_Sequence`, and the routine it names
draws and then either returns or jumps on through the next type word. That is how a polygon is built:
`PolyBegin`, then any mix of `PolyEdge`, `PolyEdgeNext`, `PolyCurve` and `PolySkip`, then `PolyFill`
with the colour.

**Sequences.** Inside a sequence node (`06`) the same type values are dispatched 8 bytes lower
(base `H5:21590` instead of `H5:21598`). Each drawing routine's sequence entry first stores the node's
size in `RenderNodeSize` for the sequence loop, then falls into the routine; `Glow` onwards are
labelled at that entry. The polygon chains need no size: their sequence entries
(`RenderNode_PolyBeginSeq`, `CPolyBeginSeq`, `PointsSeq`) are four `nop`s before the real entry.
`RenderNode_PolyFillNext` (`-$2E`) fills the current polygon and begins the next.

**Skipping edges.** `PolySkipEdges` (`H5:24692`) steps over edge records by their code byte through
`PolySkipTable`. `pea (-8,PC)` makes each case return to the loop head, and code 0 leaves two levels
up (`addq.l #8,SP`). The table has 7 entries: code `$E` would read the next opcode as an offset.

**Subtrees.** `15` pushes the current root on `RenderTreeStack`; `RenderNode_SubTree` walks the nested
tree when its parent node is reached.

| Type | Node | Draws with |
|---|---|---|
| `$2A`…`$68` | polygon chain | `BeginPolygon`, `AddPolygonEdge`, `AddPolygonCurve`, `FillPolygon` |
| `$9C`…`$156` | complex polygon chain | `BeginComplexPolygon`, `AddComplexEdge`/`Curve`, `FillComplexPolygon` (eight colours) |
| `$176`, `$1BA` | Glow, SmallGlow | two concentric discs from `GlowRadii`, or precomputed `GlowSpanShapes` |
| `$4F4` | Disc | `DrawDisc` |
| `$514` | Line | `DrawLineSpans` |
| `$530` | Triangle | `DrawTriangle` |
| `$54C` | Quad | `DrawQuad` |
| `$568` | CurveLine | `DrawCurve` (`BezierSetup`: forward differencing, step count from the control polygon) |
| `$584` | Points | pixels, three-row blobs or discs |
| `$662` | Text | `GetString`, then `DrawTextDefault` |
| `$658` | Nop | |

All drawing goes through `ColourPenTable`: a colour index selects a table of span routines, one per
run width, that write the four bitplanes of `DrawBufferPtr` directly.

## Player state

| Global | Meaning |
|---|---|
| `PlayerObjectSlot` / `PlayerObjectPtr` | the player's ship |
| `Cash` | tenths of a credit; `NewGameSetup` sets 1000 = 100 Cr |
| `CargoCapacityTonnes` / `CargoUsedTonnes` / `FuelTonnes` | the hold |
| `CurrentSystem` / `SystemHistory` | packed galactic coordinates; three previous systems |
| `StartPosition` | 1 Ross 154, 2 Mars, 3 Lave |
| `CargoTonnes` | 31 words, one per commodity |
| `MilitaryFuelTonnes` / `RadioactivesTonnes` | military drives (class 10 and up) burn the first and produce the second |
| `CombatRatingPoints` | grows with each kill (tentative) |

## Commodities and markets

There are 31 commodities, in the order of `CargoTonnes` (and the names in `Mod44_Strings`): Water,
Liquid Oxygen, Grain, Fruit and Veg., Animal Meat, Synthetic Meat, Liquor, Narcotics, Medicines,
Fertilizer, Animal Skins, Live Animals, Slaves, Luxury Goods, Heavy Plastics, Metal Alloys, Precious
Metals, Gem Stones, Minerals, Hydrogen Fuel, Military Fuel, Hand Weapons, Battle Weapons, Nerve Gas,
Industrial Parts, Computers, Air Processors, Farm Machinery, Robots, Radioactives, Rubbish.
`FuelTonnes`, `MilitaryFuelTonnes` and `RadioactivesTonnes` are entries 19, 20 and 29 of that array.

`CommodityTable` gives each commodity a base price, a price swing, a base stock and a stock swing.
Radioactives and Rubbish have negative prices.

On arrival, `GenerateMarkets` builds a market for every starport (`Starports`, `$1DA` bytes each:
31 × {stock, price}, then the ships for sale at `+$1A0`, count at `+$1D8`). Each commodity's price
and stock depend on the system's market byte (`SystemMarketBytes`):

| Bits | Effect |
|---|---|
| 0–2 | strength, scaled by `MarketStrengthScale` |
| 3 | set: exported (price below base, stock above); clear: imported |
| 7 | restricted: price doubled, stock divided by 8 |

`MarketPrice` and `MarketStock` then scale by two per-system factors through four small tables, and
add a few percent of random variation.

## Save games

`PackSaveGame` writes a file of at most `$B960` bytes:

1. the word `$0011`;
2. the object area (`$80EE` bytes), zero-run encoded: every 0 byte is followed by a count of further
   zeros;
3. Globals `+0`…`+$20B` as they are, then `+$20C`…`+$386D` zero-run encoded;
4. a pad byte to an even length;
5. a checksum long.

Every word after the magic is XORed with the low word of a rolling key that starts at `$12350FD4`
(`key = rol(key + word, 1)`, on the unscrambled word), and the checksum is the final key.
`UnpackSaveGame` rejects a file whose magic or checksum differs.

On disk the file is `SaveDirectory/CommanderName` plus `SaveExtension` (`LoadFile`, `SaveFile`,
`DeleteFileConfirm`, `ReadDirectory`). On the CD32 the same image goes to NVRAM through
nonvolatile.library.

## Galaxy

The galaxy is an 8192 × 8192 grid of sectors. A system ID packs `sector y << 19 | sector x << 6 |
index`, and `CurrentSystem` holds one.

- **Density.** `GalaxyDensity` interpolates the 128-wide byte map `GalaxyDensityMap` between four
  neighbours. At close range it adds noise from `GalaxyNoiseTable`.
- **Sectors.** `GenerateSector` first looks the sector up in `SpecialSectors`, 47 hand-made sectors
  whose systems come from fixed tables (`SpecialSystemData`, `SpecialSectorRanges`). Otherwise the
  sector holds density >> 10 systems, at most 62. Their positions and names come from
  `SectorRandomStep`, a two-long rotate-and-add generator seeded from the sector coordinates. Each system
  also gets two name-part bytes, looked up in `SystemNamePartsA`/`SystemNamePartsB`.
- **Sector record.** `+$7A` holds the system count, and `+$7C` two name-part bytes per system. `+$FA`
  holds one long per system: `$09` in the top byte, then three position bytes within the sector.
  Special sectors copy theirs from `SpecialSystemData` and `SpecialSystemNames`.
- **Attributes.** Mod3C keeps a `$30`-byte attribute record per system. Named systems (Sol, Achenar
  and others) have their own in `SpecialSystemAttributes`. Every other system takes one of the seven
  `SystemAttributeBands`, picked by squared distance from sector (`$1718`, `$1524`), with radii 3, 5,
  7, 10, 15 and 90 sectors. Beyond 90 sectors the record is empty: no market, no law, no shipyard.
  Towards the core, trade, law and tech level rise.

  | Offset | Field |
  |---|---|
  | `+0` | system |
  | `+4`, `+$B` | the two market factors (`MarketFactorA`/`B`, ×2 into `MarketPrice` and `MarketStock` as D0/D1) |
  | `+5` | tech level, 0–255 (tentative) |
  | `+6`, `+8` | shipyard sizes: 2n+1 ships of each of two kinds per starport |
  | `+7` | law level |
  | `+$A` | bits 6–7 jurisdiction (0 none, 1 Empire, 2 Federation); bits 0–5 unknown |
  | `+$C` | the 31 market bytes |
  | `+$2B` | military presence: low nibble Federal, high nibble Imperial. The stronger one sets how many military adverts the bulletin board gets, and which rank (`FederalRankPoints`/`ImperialRankPoints`) they look at. |

## Hyperspace

`Hyperspace_Service` (Mod8C slot 7) takes a command in D0:

| D0 | Does |
|---|---|
| `1` | Can the ship jump distance D1? |
| `2` | Burn the fuel for that jump |
| `0` | Push the current system onto `SystemHistory` |
| `-1` | Arrive |

**Mis-jumps.** `Hyperspace_Jump` (Mod8C slot 1) mis-jumps about 1 time in 128, and always when a
"forced mis-jump" flag is set. It sends event `$14` with an outcome drawn from `MisJumpOutcomes`:

| Outcome | Chance | Effect |
|---|---|---|
| 2 | 11 in 16 | a message only |
| 3 | 2 in 16 | the drive is destroyed (`DestroyDrive`); its tonnage, less 4 t, becomes cargo space |
| 4, 5 | 1 in 16 each | a message only |
| 6 | 1 in 16 | the ship is lost |

The range is `HyperdriveRangeTable[drive class]` / hull mass. The fuel is mass × distance / 20001 + 1
tonnes: hydrogen (`FuelTonnes`) for civilian drives, `MilitaryFuelTonnes` for military ones, which
also add to `RadioactivesTonnes`.

## Cockpit and starport

**Player flight state.** `PlayerFlightState` drives Mod24's slots 3 and 5 through
`Cockpit_FlightStates`. Some meanings are tentative:

| State | Meaning |
|---|---|
| `$00` | free flight |
| `$48` → `$4C` | inside a starport's control zone, then leaving it (back to `$00` beyond 200 km) |
| `$0C` | approaching a docking bay |
| `$10` | docking |
| `$14` | landing |
| `$50` → `$54` | docked: event 5, then docked. A new game starts in `$54`. |
| `$08` | jump started |
| `$18`–`$40` | hyperspace tunnel stages |
| `$44` | in hyperspace until `HyperspaceTimeLeft` runs out |
| `$6C`/`$70` | just arrived, in space or at a surface port |
| `$58` | the player's ship was destroyed |
| `$5C` → `$60`, `$64` → `$68` | landed. Mod94 needs `$68` to drop a mining machine. |


**Mod24 (F1, cockpit)**

| Routine | Does |
|---|---|
| `Cockpit_Draw` | speed (actual, set, relative), altitude, hull and shields |
| `Cockpit_Tick` | station-zone warnings ("FINAL WARNING: leave the area now…") |
| `Cockpit_ObjectRemoved` | "Target Lost" |
| `Cockpit_SelectView` | view selection |
| `Cockpit_DockingWarnings` | docking warnings |
| `Cockpit_ResetHold` | resets the hold |

On docking (event 5) in an escape capsule (model `$12`), it swaps the capsule for an Eagle (model `$20`).

**Mod6C (F4, comms and starport)**

| Routine | Does |
|---|---|
| `Comms_Activate` | docking and landing requests, messages, paying fines |
| `Starport_Event` | landing fee and daily berthing charge |
| `Comms_Draw` | slot 4: the contact list (keys 1–4, 5 for more) and the scrolling message queue |
| `Starport_Update` | market, repairs, equipment and shipyard pages |
| `Comms_ShowMessage` | slot 7 service other modules use to post a message with a sound |

## Portraits

Mod74 draws contact faces for Mod6C:

1. a background polygon;
2. bitmap parts picked by 3-bit fields of a seed from one of two part sets (`PortraitPartsA`/`B`,
   seed bit 0);
3. four palette colours from bits of the seed.

## Law

Mod84 keeps the player's record. `Law_CommitCrime` (its slot 7, D0 = crime) looks the crime up in
`CrimeTable`, whose fields are record points, fine, flags and witness range.

Flags:

| Bit | Effect |
|---|---|
| 2 | A witness is needed. `Law_FindWitness` looks for the nearest station or police ship in range, which sees it with a chance that falls with distance. |
| 1 | The fine is announced: "… is not permitted here. Pay a $… fine", and "an extra" fine when one is already owed. |
| 0 | The police are called, which starts the battle music. |

The fine × 10 is added to `FinesOwed`. The points go to `CriminalRecord`, and the crime's bit to
`CrimeFlags`. Both are per jurisdiction (`SystemJurisdiction`).

| # | Crime | Points | Fine | Flags |
|---|---|---|---|---|
| 0 | Failure to obey Traffic Control | 5 | 1000 | 3 |
| 1 | Launching without clearance | 8 | 500 | 2 |
| 2 | Evading payment of fine | 15 | 2000 | 3 |
| 3 | Unlawful discharge of weapon | 20 | 600 | 7 |
| 4 | Illegal Mining | 20 | 200 | 7 |
| 5 | Trading in illegal goods | 20 | 0 | 0 |
| 6 | Attempted bribery | 25 | 0 | 0 |
| 7 | Smuggling illegal goods | 30 | 2500 | 2 |
| 8 | Unlawful dumping | 40 | 3000 | 7 |
| 9 | Permit Violation | 80 | 4000 | 7 |
| 10 | Piracy and murder | 300 | 10000 | 7 |

When the player docks (event 5), a random roll against `SystemLawLevel` decides whether the hold is
searched. Any cargo marked restricted in that system's market (`SystemMarketBytes` bit 7) counts as
smuggling. `Law_Tick` then launches police from the station that saw the crime (`CrimeWitnessPtr`).

## Mining

Mod94 runs the MB4 mining machine:

- **Deploying.** `Mining_Service` drops a machine on a planet and assesses the surface (strings `$A211`
  onward: too hot, too cold, sulphurous, water, minerals, metals, precious metals, mined out).
- **Filling.** Each week (event `$10`), every machine in `MiningMachines` moves one unit into its
  hopper, up to 10.
- **Collecting.** Loading the hopper puts the ore in the hold. Picking the machine up
  (`Mining_UpdateMachine`) takes 30 t of capacity and sends event `$17`. Machines in the current
  system are respawned on event 2.

## Traffic

- **Populating.** On arrival, Mod64's `Traffic_Populate` creates random numbers of each kind of ship:
  up to four per starport, at most 25 (`Traffic_CreateShip`). Police come from the starports' ship
  lists.
- **Updating.** Every ship Mod64 controls is updated through its slot 5 (`Traffic_UpdateShip`), which
  jumps on the AI state at object `+$D3` through `Traffic_AiTable`.
- **States.** Slot 5 moves the ship and slot 6 decides; `Traffic_AiTable` holds both offsets for each
  of the 34 states. They are named from the routines that set each state:

  | State | Meaning |
  |---|---|
  | `$04`–`$14` | attacking the object in `+$D2`. Pirates start in `$14`. When the target is the player it gets "Ship is Under Attack". |
  | `$24` | hit ship: "You're going to regret dealing with …", then `$04` |
  | `$28` | evading a missile (set by `LaunchMissile` on the target) |
  | `$2C` | parked at a starport |
  | `$3C` | still in hyperspace, until the time in `+$7E` |
  | `$40` | emerging: drawn as the hyperspace cloud (model `$BA`, its own model kept at `+$BA`) |
  | `$6C` | a hyperspace cloud |
  | `$44` | missile |
  | `$48` | mine |
  | `$4C` | cargo from a destroyed ship |
  | `$50` | jettisoned cargo ("Scooping … into Cargo Bay") |
  | `$5C` | debris, model `$C2` (tentative) |
  | `$64` | destroyed |
  | `$84` → `$70` → `$78` | docked until `+$7E`, asking for clearance, launching |
  | `$20` | set course for the starport in `+$D4` |
  | `$00` | fly to the object in `+$D2`; on arrival ask to dock |
  | `$80` → `$74` → `$84` | docking approach, in the bay, docked |
  | `$1C` | clearing the starport after launch |
  | `$38` | leave: jump to a nearby system (`Traffic_PickJumpDestination`) or pick another starport |
  | `$68` | jumping out: shown as a cloud, then removed |

  Docking goes through `Starport_Service` (Mod44 slot 7):

  | D1 | Request |
  |---|---|
  | 0 | find the starport |
  | 1 | assign a bay |
  | 2 | leave the bay |
  | 3 | docking |
  | 4 | docked |
  | 5 | ask for launch clearance |

- **Kinds.** Object `+$EC` holds the kind given to `Traffic_CreateShip`:

  | Kind | Ship |
  |---|---|
  | 1 | trader |
  | 6, 7 | pirates (7 spawns three in formation) |
  | 8 | hit ship |
  | `$0B` | parked |
  | -3 | missile |

## Preferences

The click codes come from `Options_Hotspots`, and each flag is a byte toggled with `eor #$FF`.

**Display and controls**

| Code | Flag | Option |
|---|---|---|
| `$81`–`$84` | `ShapeDetail` | shape detail |
| `$85` | `OptSpaceDust` | space dust |
| `$86` | `OptBackgroundStars` | background stars |
| `$87` | `OptLockExternalView` | lock external view |
| `$88` | `OptReverseLeftRight` | reverse left-right |
| `$89` | `OptReverseUpDown` | reverse up-down |
| `$A9` | `OptEliteControls` | Elite controls |
| `$9A` | `OptShowTargetingTunnels` | targeting tunnels |
| `$9B` | `OptTunnelsForShips` | tunnels for ships |
| `$9C` | `OptFilenameExtensions` | filename extensions |

**Sound**

| Code | Flag | Option |
|---|---|---|
| `$8A` | `OptSoundEffects` | sound effects |
| `$8D` | `OptEngineSound` | engine sound |
| `$A8` | `OptSpaceStationSound` | space station |
| `$A4` | `OptWindNoise` | wind noise |
| `$8E` | `OptIconBeeps` | icon beeps |

**Music**

| Code | Flag | Option |
|---|---|---|
| `$8B` | `OptMusic` | music on |
| `$A5` | `OptMusicAfterHyperspace` | after hyperspace |
| `$A6` | `OptDockingMusic` | docking music |
| `$A7` | `OptMusicInBattles` | in battles |
| `$8C` | `OptContinuousMusic` | continuous music |
| `$91`–`$98` | `MusicTracksEnabled` | the music tracks to choose from |

## Sound

The driver is in chip hunk 3. `SoundCommand` writes a sound or music number to the driver.

| Routine | Does |
|---|---|
| `PlaySoundEffect` | effect `$14` is the icon beep, gated by `OptIconBeeps` |
| `PlaySoundEffectAt` | by distance |
| `PlaySoundEffectVolume` | at a volume |
| `PlayObjectSound` | sound from an object |
| `PlayMusic` | D0 = track; negative = random from `MusicTracksEnabled` |

`Music_UpdateChannel` (`H3:131E`, A0 = channel state, A2 = Paula channel registers) reads a word
stream: words above `$64` are periods, and words `0`…`$3C` in steps of 4 index `Music_CommandTable`
(16 long pointers to the command handlers).

## The Ghidra project

`ApplyFrontierLabels.py` is idempotent: a second run reports every change counter at 0. (The "A5 call
overrides" and "context dropped" figures count sites, not changes.) What it does beyond names:

**Code discovery.** It disassembles jump-table targets, callback addresses, the code that only
indirect jumps reach, and a function at every call target, also one inside another routine (a
second entry such as `RenderModelA0`). Where Ghidra's constant propagation guessed an address
register and turned code into data, flow from real code wins: the guessed references go and the
code is disassembled. Computed references that land on no instruction are deleted: 686 at first,
mostly `jsr (n,A5)` read as pointers.

**Functions Ghidra made on data.** HunkToElf exports every symbol, and Ghidra's ELF loader marks them
as entry points, so it disassembled data such as the module headers, `GlowRadii` and
`MisJumpOutcomes`. The script drops the entry-point mark from every LABEL and OBJECT, removes such
functions, and turns an OBJECT's bytes back into data.

**Flow overrides.**
- **Call-returns.** `jmp (n,A5)`, `jmp (n,An)` through module or object pointers, and every branch
  onto another function's entry (conditional or not) are tail calls. Without that, the decompiler
  inlines the other function.
- **Thunks.** A function that is one `bra`/`jmp` to another, such as a module slot, is a thunk, and
  its jump stays a plain jump.
- **Returns.** `jmp (An)`, where An was popped from the stack or loaded once on entry (the polygon
  routines), is a return.
- **Switches.** PC-relative word tables whose targets lie inside the function, plus
  `Music_CommandTable`, are written as switch overrides with their computed references.

**Calling conventions.** The stock 68000 `__stdcall` assumes D2–D7/A2–A6 survive a call, which is
wrong for this hand-written code. Two conventions are added through a compiler-spec extension:
`__asmcall` (only A5, A6 and SP survive) and `__asmcall_a5a6` (only SP survives). Each routine gets
the narrowest one its code allows. That comes from a path-sensitive fixpoint over every exit:
registers it writes, minus those it pushes and restores, plus what its callees clobber. Thunks share
their target's convention.

**No return.** `RestartMainLoop` and `A5Fn_035A` reload SP from `MainLoopStack` (`Globals+$388E`,
saved by `Main`) and never return.

**Volatile memory.** Every global the interrupt handlers (`VBlankServer`, `BlitterHandler`,
`CopperHandler`, `InputHandler`) or their callees write sits in a volatile block
(`hunk04_volatile_*`). The decompiler therefore does not cache it across a loop such as
`WaitVBlank`. The custom chips and CIAs are volatile too.

**Unreferenced code.** Twelve routines have no reference of any kind: no call, no table entry, no
pointer in the image. They are named `Unref_H<hunk>_<offset>`, or `Mod0C_Unref_…` inside Mod0C, and
carry a plate saying so. They may be dead, or reached by a computed jump not yet resolved. A
speculative disassembly of every remaining non-zero undefined range finds no further routine, only
three word tables.

**Decompiler warnings that remain**, all explained:

| Warning | Where | Why |
|---|---|---|
| Globals starting with `_` overlap | ~100 | cosmetic: a typed global inside a larger one |
| Subroutine does not return | 8 | correct: paths into the two longjmp routines |
| Switch is manually overridden | 6 | informational: the overrides above |
| Removing unreachable block | `ShapeOp_1F_Planet` | real dead code: `move.b`, then `asl.w #6`, cannot set bit 15 |
| Removing unreachable block | `GenStringCase_28`/`29` | Ghidra's `divu`/`divs` p-code never sets V, so the overflow path after `bvs` looks dead (19 such sites carry a comment) |
| Removing unreachable block | `Galaxy_SystemAt2` | correct for that entry, which fixes D0 = 2 |
| Do nothing block with infinite loop | `Cockpit_SpawnPlayerShip`/`A0` | deliberate: `Cockpit_Hang` (`bra.b *`) when spawning fails |
| Type propagation not settling | `Mod94_07`, `Mining_Service` | a decompiler limitation |
| Restarted to delay deadcode elimination | 2 | informational |

**Building from scratch.** Import `Frontier.elf` and auto-analyse. Run the apply script, run
auto-analysis again (some references only appear once the A5/A6 values are set), then run the apply
script again. The result matches this project in function count (1228), conventions, overrides
and warnings. It differs in how Ghidra splits shared tails: `FUN_01801B9A` and `FUN_01A010D8` exist
only in a fresh build, `FUN_01300C38` and `FUN_01801754` only here. It also differs in which function
owns some shared code (about 30 bodies, and 6 conventions that follow from them). That ownership
depends on the order functions were made, and recomputing every body does not settle it: Ghidra
swaps 8 bodies back and forth on every pass.

## Still open

- Confirming that `1F` draws planets and that `1E -$7FF` is the system map.
- Player flight states `$04`, `$5C`–`$68` and the tunnel stages.
- Attribute record bytes `+9`, `+$2C`/`+$2E` and the low bits of `+$A`; confirming `+5` is tech level.
