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
- **Any routine some caller reaches with the register changed.** Examples: `Cockpit_InHyperspace` builds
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
   `InitModuleTable`, then `PlayMusic(9)`: the Main Theme with its intro (table track 10), skipped when continuous music is on.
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
| 0 | `InitModuleTable`, `InitGameState` (D0 = phase 0–4) | init/reset. The high byte of D0 appears to be the start choice (Mod1C start coordinates, Mod34 focus, Mod5C: keys '1'-'3' give `$0001`/`$0101`/`$0201`, the three starts; key '4' gives `$0501`, "Last Saved Position" (reloads the file `Files_SetLastFile` remembered); key '5' gives `$0401`, "Select Position from disc", the file screen H9:431A) |
| 1 | `DispatchHotkey` | activate (hotkey pressed) |
| 2 | `BroadcastModuleEvent` | event, D0 = event number |
| 3 | `UpdateModules` | per-frame update |
| 4 | `DrawModules` | per-frame draw |
| 5 | `UpdateAllObjects` | update one object the module controls (object byte `+$5E` = module number). Exception: `Hyperspace_Jump` calls Mod5C's slot 5 directly to pack a compact snapshot (`Files_PackJumpSnapshot`) |
| 6 | `UpdateObjectDecisions` | per-second decision step for objects whose slot flag `$02` is set |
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
| `$0B` | an object moved into another reference frame (sent only by H5:2D57A, the shared tail of `MoveToParentsFrame` and `EnterChildFrame`; no slot-2 handler tests for it) |
| `$0E` | the player landed away from any starport (flight state `$64`, H8:145E). No module reacts: none of the slot-2 handlers on mask bit 1 (Mod1C H12:1D58, Mod24 H8:271C, Mod2C H9:90, Mod44 H7:19362, Mod64 H9:5F64, Mod6C H10:4A, Mod7C H11:E56, Mod84 H11:2974, Mod94 H11:3916 when its mask is `$16`) tests for it. Mod94 checks flight state `$68` directly (H11:3E20) |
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
| 0 | Mod0C | | Star-system generator: bodies, orbits, surface starports and orbital stations |
| 1 | Mod14 | | Default object controller (slot 5: flight/orbit step, timers) |
| 2 | Mod1C | F2 | Galaxy: star systems, galactic map; slot 7 = system at coordinates |
| 3 | Mod24 | F1 | Cockpit and flight display |
| 4 | Mod2C | | 3D view and the console panel |
| 5 | Mod34 | (F2) | System map (orrery) with time controls; autopilot target selection |
| 6 | Mod3C | | Per-system attributes: special-systems table, else bands by distance from a centre |
| 7 | Mod44 | | Commodities (31) |
| 8 | Mod4C | | Intro sequence |
| 9 | Mod54 | | The name generator (`Names_Generate`: people, towns, stations, ships, firms, police, registrations) |
| 10 | Mod5C | `$FE` | Preferences, load/save (disk and CD32 NVRAM) |
| 11 | Mod64 | | NPC traffic: spawns ships on entering a system |
| 12 | Mod6C | F4 | Comms, starport services (465 strings) |
| 13 | Mod74 | | Portrait: a face built from bitmap parts chosen by a seed, for Mod6C's adverts and video link (`Comms_DrawPortrait` H10:2DEE, seed H4:2EEC from the port's `+$76`) |
| 14 | Mod7C | F3 | Status pages (equipment, profile, crew, cargo, contracts, missions, mining), contracts and ranks, game over |
| 15 | Mod84 | | Law: crimes and fines |
| 16 | Mod8C | `h` | Hyperspace: jump and arrival, fuel check and burn, the last three systems |
| 17 | Mod94 | | Mining and prospecting |

## Text

Strings are referenced by 16-bit IDs. `GetString` (`H5:27644`, `A5_00B4`) doubles the ID and dispatches on the
carry and sign:

| ID range | Source | Rule |
|---|---|---|
| `$0000`–`$2FFF` | `CoreStrings` (`H5:27782`) | entry ID. Only two entries exist ("hello there", "how are you"); nothing uses this range |
| `$3000`–`$3FFF` | code, through `GeneratedStringTable` (`H5:274CA`) | case ID-`$3000`. Only `$3000`–`$3029` exist |
| `$4000`–`$7FFF` | the table at `StringTable4000Ptr` (`H4:399E`) | entry ID-`$4000`. Normally `DefaultStrings4000` (126 strings); while the intro runs `IntroStrings4000` (`H8:6F0E`, 33) |
| `$8000` and up | module *n* = (ID >> 9) & `$3F` | slot 9 of `ModuleTable[n]` with D0 = ID*2 (16 bits); the slot masks `$3FE` to get index*2 |

**The module is in the ID, not the active screen.** Any code can print any module's string: the cockpit
draws `$9890` ("Energy Bomb", Mod6C), Mod6C's adverts insert `{85FF}` (a Mod1C system name) and `{9203}`
(a Mod54 person name). The ID base of module *n* is `$8000 + n*$200`:

| Module | IDs | Table | Entry for ID |
|---|---|---|---|
| Mod0C | `$8000`–`$8025` | `Mod0C_StringTable` H7:36DC (38) | ID-`$8000` |
| Mod1C | `$8400`–`$85FF` | `Mod1C_StringTable` H12:2EE (261) | ID-`$8401`; `$8400`, `$85FE`, `$85FF` are generated |
| Mod24 | `$8600`–`$8638` | `Mod24_StringTable` H8:3EE8 (57) | ID-`$8600` |
| Mod34 | `$8A00`–`$8A03` | `Mod34_StringTable` H7:57DC (4) | ID-`$8A00` |
| Mod44 | `$8E00`–`$8E1F` | `Mod44_StringTable` H7:1A100 (31) | ID-`$8E00`; `$8E1F` = generated price list |
| Mod54 | `$9200`–`$92FF` | none | generated name of kind ID-`$9200`, seed A2 |
| Mod5C | `$9400`–`$9420` | `Mod5C_StringTable` H9:4A98 (33) | ID-`$9400` |
| Mod6C | `$9800`–`$99D0` | `Mod6C_StringTable` H10:36B6 (465) | ID-`$9800` |
| Mod7C | `$9C00`–`$9C7C` | `Mod7C_StringTable` H11:171A (125) | ID-`$9C00` |
| Mod84 | `$9E00`–`$9E0C` | `Mod84_StringTable` H11:3226 (13) | ID-`$9E00` |
| Mod94 | `$A200`–`$A21D` | `Mod94_StringTable` H11:3EF4 (30) | ID-`$A200` |

Mod14, Mod2C, Mod3C, Mod4C, Mod64, Mod74 and Mod8C have `rts` in slot 9: their IDs produce nothing, and A0
is not advanced.

**Tables.** A table is a list of signed words, each the offset of its string from the table start; the
strings follow the table, so the first offset / 2 is the entry count. `SetTables` (`A5_01C2`) installs a model
table (A0, long offsets) and a `$4000` string table (A1) in `ModelTablePtr` / `StringTable4000Ptr`;
`SetDefaultTables` puts back `H5:4` and `DefaultStrings4000`. Only the intro calls `SetTables`.

**Encoding.** Plain bytes, no compression and no word tokens; reuse happens through the `$FF` code.
`ExpandStringFromTable` (`H5:27660`, `A5_0180`) copies the string to A0:

| Byte in the table | Copied as | Meaning when drawn |
|---|---|---|
| `$00` | `$00` | end; A0 is left past it |
| `$01 n` | `$01 n` | colour *n* (`GlyphPenTable[n]`) |
| `$0D` | `$0D` | newline: 10 rows down, back to `TextLineStartX` |
| `$20`–`$7C` | itself | ASCII, with font oddities: `[` is ü, `` ` `` ä, `^` the degree sign, `@` the copyright sign (tentative), `{` "h⁻¹", `|` "s⁻¹" |
| `$7D`–`$81` | itself | icons: four arrows (target direction) and a box (menu bullet) |
| `$82`–`$92` | itself | accented letters (ç, é, ...) and the hex digits A–F that `FormatHex32` writes |
| `$FD x` | `$1E x` | move to pixel column 2*x on the current line |
| `$FE x y` | `$1F x y` | move to pixel (2*x, y) |
| `$FF hi lo` | the expansion of ID `hi:lo` | recursive `GetString`; the inserted text overwrites the zero |

The drawing routines (`DrawText`, `DrawTextPlain`) act on the copied forms `$1E`, `$1F`, `$01`, `$0D`.
`WrapStringToWidth` measures with `WrapGlyphWidths` and treats `$0D`, `$1E` and `$1F` as line starts.

**Parameters.** An expansion reads five registers of whoever called `GetString`: D1, D2, D3, A2, A3. They
reach nested strings unchanged, because the generated cases save D1–D3 and the slot-9 handlers that use
registers (Mod54) preserve them. `GetString` destroys D0 and A1, and a module ID also D7 and A4.

**Generated IDs** (the case routines are `GenStringCase_NN` = ID `$30NN`):

| ID | Writes | ID | Writes |
|---|---|---|---|
| `$3000` | nothing (rts) | `$3016` / `$3017` | the text at A2 / A3, expanded (codes in it work) |
| `$3001`–`$3003` | D1 / D2 / D3 decimal | `$3018`–`$301A` | the string whose ID is D1 / D2 / D3 (low word) |
| `$3004`–`$3006` | D1–D3 / 10, one decimal | `$301B` / `$301C` | the string whose ID is A2 / A3 (low word) |
| `$3007`–`$3009` | D1–D3 / 100, two decimals | `$301D` / `$301E` | A2 / A3 decimal |
| `$300A`–`$300C` | D1–D3 / 1000, three decimals | `$301F`–`$3021` | D1–D3 tonnes: "*n*t", or "-" when 0 |
| `$300D`–`$300F` | date of day number D1–D3: "d-Mon-yyyy" | `$3022` | the text at A2, wrapped at 40 pixels |
| `$3010`–`$3012` | time of day D1–D3 (2^32 = a day): "h:mm:ss" | `$3023`–`$3025` | speed D1–D3: below 290910 units, D1 x 0.34375 "km h⁻¹" with one decimal; above, D1 x 0.0000952 "km s⁻¹" with two (one unit is about 0.095 m/s) |
| `$3013`–`$3015` | D1–D3 as 8 hex digits | `$3026`–`$3028` | date of day D1–D3 without the year: "d-Mon" |
| | | `$3029` | today: `GameTimeHi` as "d-Mon-yyyy" |

Day numbers count from year 0: `divu #1461` splits off four-year cycles whose first year has 366 days, then
`DayOfYearTable` (366 words: day in bits 0–4, month in bits 5–8) and `MonthNames` give the text.

**Mod1C's generated names.** `$8400` names system D5 of sector (D3, D4): one of the 47 `SpecialSectors`
gives Mod1C_StringTable entry `SpecialSectorRanges[k]/2 + D5`; any other sector gets three syllables from
`SystemNameSyllables` picked by a hash of the coordinates, the first capitalised. `$85FF` names the system
packed in D1 (y << 19 | x << 6 | index), `$85FE` writes " (x,y)" for it, relative to Sol's sector
(`$1718`, `$1524`).

**Mod54's names** (`Names_Generate`, kind = ID-`$9200`, seed A2): kinds 0–5 are people (1 male, 2 female,
4 surname only, 0/3/5 choose by the seed), 6–`$E` a pattern from `Mod54_StringTable` (`NameKindFirstPart`,
`NameKindPartCount`) with a surname as `{3016}`, `$F` "AB-123", `$10` "+ 123A", above that "AB * 1". About
one surname in ten is a first name plus "s" or "son".

**Routines that take a string ID:**

| Routine | ID in | Other inputs |
|---|---|---|
| `GetString` (A5_00B4) | D0 | A0 buffer; D1–D3/A2/A3 for codes |
| `GetStringWrapped` (A5_00C0) | D0 | as above, D7 wrap width |
| `DrawStringId` (A5_00DE), `DrawStringIdMode` (A5_00BA), `DrawStringIdModeBoth` (A5_00C6) | D0 | D4 colour, D5 x, D6 y, D7 width; D1–D3/A2/A3 for codes. Callers often load D0/D4–D7 together with `movem.w (d16,PC)` from a 5-word record after the code |
| `Comms_ShowMessage` (Mod6C slot 7, also `Comms_Service`, `jsr $20(aN)` after `movea.l $6C(a6),aN`) | D0 | D1–D3; A0 = sender, used as the A2 parameter; A2 = the A3 parameter; D7 style |
| `Status_PostMessage`, `Cockpit_ShowMessage` | D0 | as `Comms_ShowMessage` with D7 = -1 |
| `Comms_ShowText` | D0 | D1–D3, A2, A3 as given |
| `Comms_AddMenuItem` | D0 | the ID is also the action (`Comms_SelectMenuItem` jumps on ID-`$9800`) |
| `Status_DrawTitle`, `Status_DrawText`, `Options_DrawText` | D0 | fixed positions |
| `Starport_TellPlayer` | D1 | D2 bay; the station in A1 |
| `Galaxy_DrawString` | D0 = (ID-`$8400`)*2 | D4 colour, D5 x, D6 y |
| `SystemMap_DrawString` | D0 = (ID-`$8A00`)*2 | D4–D6 |
| `Names_GetString` | D0 = Mod54_StringTable index (not an ID) | |

Other text routines: `DrawText` (with a drop shadow), `DrawTextMode` (a chosen plot routine), `FormatNumber` (number to decimal text), `ParseNumber` (the reverse) and `InputText` (the line editor).

**In Ghidra** the apply script writes the text of each string ID as an end-of-line comment at the call that prints it. It finds the ID by walking back from the call to the last write of the ID register in the same straight run of code: a `move`/`moveq` immediate, or the first word of a `movem.w (d16,PC)` record.

IDs also sit in data: `EquipmentNameIds` (`H5:2E46C`), `GalaxyMapLabels` (index*2), the `$662` render node
(`RenderNode_Text`, ID at node `+$0E`) and the model Text command (`ShapeOp_0A_Text`, with A2 = the object's
`+$F6` name for `{3016}`), and base+n sites such as `$84C9`+government, `$84BA`+economy, `$9C3C`+rating,
`$9C45`+legal status, `$9C6B`+award, `$9E02`+crime, `$A202`+prospect, `$8E00`+commodity.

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

A glow node (`EmitCircle` H5:23826) is built for projected sizes 1-9 (0 and larger go elsewhere): `+0` type `$176`,
or `$1BA` when the model's far-appearance word has bit 7 of its high byte set; `+2` inner pen, `+4/+6` x, y, `+8`
size, `+$A` outer pen (the colour halved plus `$222`). `RenderNode_Glow` takes its radii from `GlowRadii`
(inner at H5:216F3 + size, outer at H5:216FC + size). `RenderNode_SmallGlow` draws record `size` of the span shapes
based at H5:218C4: first shape in the outer pen, then the second in the inner pen.

## Input

| Routine | Does |
|---|---|
| `GetKey` | returns a key code through one of two keymaps |
| `PostKey` | pushes a key back |
| `GetMouse` | D0 = x, D1 = y, D2 = buttons |

Clickable regions are 5-word `Hotspot` records `{x1, y1, x2, y2, key}` in `HotspotList`, ended by a
negative word. When the player clicks inside one, `GetKey` returns its key: codes `$80` and up for
icons. Functions: `AddHotspots`, `AddDefaultHotspots`, `AddHotspotCentred`, `RemoveHotspot`,
`ClearHotspots`. The list starts at `Globals+$38B2` (H4:39C6).

The CD32 pad, mouse and joystick are read in the vertical-blank interrupt through `ReadJoyPort`
(`PollJoyPort`) into `MouseY`, `MouseButtons`, `StickX`/`StickY`/`StickButtons`; the keys `,` `.` `A`
`Z` and space work as a keyboard joystick. `KeyDownTable` (H4:408E) holds the keys held down.

## Objects

Ships, stations, planets, missiles and cargo live in 115 slots. `ObjectAreaPtr` (usually also in A4)
points at one flags byte per slot, followed by the records. `ObjectOffsetTable` gives each record's
offset, and `GetObjectA0`/`GetObjectA1` turn a slot number into a pointer.

**Slot flags**

| Bit | Value | Meaning |
|---|---|---|
| 0 | `$01` | Updated by `UpdateAllObjects` |
| 1 | `$02` | Gets the per-second decision call (module slot 6) from `UpdateObjectDecisions` |
| 2 | `$04` | Solid: only these are tested by `CheckCollisions` and `CastRay` |
| 4 | `$10` | Can be a frame of reference |
| 3 | `$08` | Drawn by `DrawAllObjects` |
| 5 | `$20` | Temporary: freed by `ClearTemporaryObjects`, reused by `FindFreeObjectSlot` |
| 6 | `$40` | Reset by `ResetObjectScreenPositions` |

**Record.** Slots 1–114 are `$11E` bytes apart; slot 0's record is 96 bytes. The layout read so far
is the `Object` structure in `Tools/FrontierTypes.txt`, which the apply script turns into a Ghidra
type: the decompiler shows `object->hull` instead of `*(short *)(A0 + 0xb8)` wherever a routine with a
signature hands it an `Object *`. The main groups:

| Offset | Field |
|---|---|
| `+$00` | orientation matrix, 3 × 3 words; `+$46` the matrix composed with the parent's |
| `+$14`, `+$2C` | cached absolute and relative position, three 64-bit values each (low longs, then high longs) |
| `+$44` | parent slot (frame of reference) |
| `+$5A`, `+$5D`, `+$5E` | model × 2, own slot, controller module |
| `+$62`..`+$6A` | velocity, three longs |
| `+$72`.. | shape variables; `+$74` is the undercarriage for ships |
| `+$76` | name/registration seed |
| `+$86`..`+$8A`, `+$8C`..`+$90` | rotation rates, thrust (words) |
| `+$9E`, `+$A2` | equipment fitted / damaged (bit list in the type) |
| `+$A6`, `+$A8`, `+$AC` | drive, lasers per mount, missile pylons (8) |
| `+$B4`..`+$B8` | shields, maximum shields, hull |
| `+$D2`..`+$D4` | AI target, AI state, destination |
| `+$EA`..`+$F2` | free capacity, kind, AI jump fuel, bounty, fuel |
| `+$F6` | 20-character name (station name, message sender, text painted on the model) |
| `+$118` | port flags, set by Mod0C (H7:67E–7B2): bit 4 every starport (body type ≥ `$40`); bit 5 a surface starport (type `$46`, parent the planet); bit 6 a surface starport with open pads (models `$5A`–`$64`; the others, `$66`–`$6C`, are hangar ports). Bit 7: test the model hull in `CollideObjects` |

**Routines:** `SpawnObject`, `FreeObject`, `CopyObject`, `ObjectMoveBy`, `ObjectIntegrateVelocity`,
`SetObjectThrustClamped`, `ForEachObject`, `ForEachOnScreenObject`, `RemoveObject`, `DamageObject`,
`FireWeapon` and `LaunchMissile`.

**Units.** Positions, radii and `PlayerAltitude` are in millimetres. Four places agree:

- the HUD prints the altitude / 1000 as "Alt. n m" (`$8622`, H8:21B6);
- the target indicator converts lengths to km and AU with factors that make one unit 1.0005 mm (H8:2584–25A6);
- model bounding radii come out at 3 m for the escape capsule, 10.4 m for the Eagle, 10 km for a surface starport and 6,100 km for model `$8A`;
- radii and positions are 48- and 64-bit.

**Altitude.** `CheckCollisions` returns in D2 the clearance (distance − both radii) to the last solid object whose bounding range the ship is inside without touching it, or −1 if there is none (`CollisionAltitude`). Mod24 copies it to `PlayerAltitude` each frame.

## 3D models

**Table.** `DefaultModelTable` (`H5:4`) holds 290 long offsets from the table start. The intro swaps
in its own tables with `SetTables`; `SetDefaultTables` restores them.

**Model record**

| Offset | Field |
|---|---|
| `+$00`, `+$02`, `+$06` | offsets of the command list, the vertex list (4 bytes per vertex pair: type, x, y, z) and the normal list (4 bytes: vertex, nx, ny, nz) |
| `+$04`, `+$08` | vertex cache bytes (32 per vertex), normal cache bytes |
| `+$0A`, `+$0C` | scale exponent, depth-key shift |
| `+$0E` | bounding radius |
| `+$10` | distance exponent from which the model is not drawn |
| `+$12` | far-away appearance: high byte bit 7 = small glow, low 12 bits = colour; high nibble also goes to object `+$118` |
| `+$14` | distance exponent from which it is drawn only as a circle or glow |
| `+$16/+$18` | size |
| `+$1A` | offset to the model's collision program |
| `+$1C` | offset to the `ShipData` record, or 0 |

**Numbering.** Object `+$5A` holds twice the table entry; this file writes "model `$xxx`" for the `+$5A`
value and "entry n" for the index. Entries 0, 1 and 105 are null and the table really ends at entry 248
(249-289 are null). `ShapeOp_0E`/`1B` take the entry number (command >> 5).

**Header sizes.** Every model drawn by `DrawObject` has the full `$1E`-byte header. Sub-models and the models
drawn through `DrawModelInViewSpace` (the bay models, the star field) have a `$10`-byte header: their vertex list
starts at `+$10`. After the command list a ship model has 1-4 four-byte records (for example `0578 3390 0579 3390`
in the Cobra Mk III), then the collision program and the `ShipData`; what reads those records is not known.

**What the entries are** (each header is labelled in `FrontierLabels.txt`):

| Entries (model) | Contents |
|---|---|
| 2 (`$004`) | missile or mine on a pylon: ships draw it at their pylon vertices with fv1 = the pylon's missile type |
| 3-9 | mines, the four missiles (each draws entry 2 with fv1 set), escape capsule |
| 10-38, 40, 41 | the ships (`ShipData` names). 17/18 (Eagle Mk2/Mk3) draw 16, 34 (Imperial Trader) draws 32, 38 (Panther) and 40 (Lynx) share hull 131 |
| 42 / 43 / 44 | orbital trading post / orbital station / orbital city (Sol's Daedalus, Galileo, Abraham Lincoln templates) |
| 45-48, 49, 50 | surface starports: `SystemGen_StarportModels` group 0, group `$30`, group `$48` |
| 51-54 | airless surface bases (group `$18`); they contain the hangar entrance 148 ("PRESSURE SUITS MUST BE WORN") |
| 55-58 | mission-target installations (Mod7C table H11:138E) |
| 59 | space dust; 60 mining machine ("MB4") |
| 61, 63-87 | bodies: 61 asteroid, 63 rocky planet, 64 small barren, 66 corrosive, 67 methane, 68 small terraformed (Mars), 69 terraformed/life, 70 indigenous life, 71 water/corrosive, 72 Earth, 73-75 gas giants, 76 brown dwarf, 77-86 stars, 87 white dwarf. 65 is not referenced by `SystemGen` |
| 62 | irregular asteroid moon (Phobos, Deimos, Amalthea) |
| 88-104 | star field, system-map orbit/ship/marker, cargo canister, hyperspace cloud, explosion, laser beam, hit flash, debris, clouds, ECM flash, rubble, surface scenery |
| 106-248 | sub-models only: ship equipment (120 fuel scoop, 121 ECM, 122 naval ECM, 123 scanner, 124 laser gun, 111/112 undercarriage), the bay models `$120`/`$122`/`$126` (entries 144/145/147), the advert board 146, and the parts of stations, cities and planets |

Body models follow `SystemGen_ClassTypes`/`ClassModels` (type/2 indexes the body-type strings from "Binary
system" = 0: 1 asteroidal ... 30 blue supergiant), and `SystemGen_FinishTerrestrial`/`FinishThinAtmosphere`
override the model by temperature: `$84` thick corrosive or ammonia, `$86` methane, `$88` small terraformed, `$8A`
life, `$8C` settled life world, `$8E` water/corrosive. Surface scenery (AI state `$54`, `Cockpit_AtmosphereEffects`)
comes from the table at H8:944: `$CA` rubble and `$D0` rocks on barren bodies, `$CC`/`$CE` on life worlds, `$C6`
clouds on gas giants and corrosive worlds; the table pointer per planet model is at H8:9C4 (`movem` reads it at
`$9C4`, Ghidra shows `$9C2`).

`AuxModelTable` (`H5:116A0`, 14 entries) holds the two 3D fonts of `ShapeOp_0A` (entries 0 and 1: glyph command
offsets at header `+$20`, one word per character from space), the sector star plot (2), the death-scene stone (3),
the galactic-map cursor (4) and the map labels (5 "CORE", 6 "SYSTEMS", 10 "IMPERIAL.SYSTEMS", 12 "YOU ARE HERE").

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
- **Variable operands.** They let a model's appearance depend on the object's state: a constant, a
  word of the object record (`+$72` + index) or a word of the render frame. The byte and word forms are
  given below the op table.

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
| `0B`, `0C` | LodSkip | skip by distance against a threshold scaled by the detail setting, or (operand bit 15) by a normal's facing (skip size in the upper bits, 0 = end) |
| `0D`/`1D` | Calc | frame variable = A *op* B, 16 operations (0D the even ones, 1D the odd ones): add, subtract, multiply, divide, shifts, min, max, sine/cosine multiply, AND, an indexed object read. Variables 7 and up overlap the frame's eye, light and matrix fields |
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
| `19` | Rotate | rotates two axes of the working matrix by an angle; negative resets it. Reads nothing from the stream |
| `1A` | SelectColour | picks the base colour from seven inline words by a variable; the words are present only when the variable byte is non-zero |
| `1B` | SubModelColScale | `0E` plus a word with the child's colour and a scale offset (constant or frame variable): the laser guns, sized by laser type |
| `1C` | SetAxes | working matrix = object matrix with axes permuted or negated |
| `1E` | VertexBank | ≥ 0: moves the vertex base by a constant or variable count (animation frames). `-$7FF` (word `$801E`, only in `AuxModelTable` model 2): draws the stars of a galactic-map sector from `GenerateSector`: a drop line, a disc coloured by star type (red `$D00` to blue-white `$BCE`) and the name when close. Other negatives restore the saved axes. |
| `1F` | Planet | planets and stars (entries 61, 63–86, 195, 196; the white dwarf 87 is drawn without this op): true horizon from distance and radius, the terminator about the light direction with twilight bands, atmosphere bands and the sky colour from inside, surface outlines and polar caps; depth clamped behind ships. Detail from `DetailShift` (`H4:332`). Stars (77–86) are flat-coloured with the glow bit |

Operand bytes after the command word, as the handlers read them (checked over all 246 models: 216 command
streams end exactly at the next structure, the others at the 4-byte records described above):

| Op | Bytes | Layout |
|---|---|---|
| `01` | 4 | word radius (variable when bit 7 is set), vertex byte, flags byte |
| `02` | 2 | vertex B (high byte), vertex A (low byte) |
| `03`, `07` | 4 | vertices in bytes 1, 2, 0; normal in byte 3 |
| `04`, `08` | 6 | four vertex bytes, then the normal word |
| `05` | 2 + n | normal (low 7 bits), n = high byte = edge-list bytes |
| `06` | 0-2+ | command >> 5: 0 close; `$7FF` open at the model centre; `$7FE` open at the far key; `$7FD` + a word: centre + z; bit 8 clear: at vertex (low byte); bits 8-10 set + a word: vertex + z; bit 8 (and 9) set: a list of vertex words, continued while bit 15 is set, depth = max (min with bit 9) |
| `09` | 4 | two vertices and the width |
| `0A` | 6 | (font << 12, scale << 8, normal), (axes << 8, vertex), string ID |
| `0B`, `0C` | 2 | bit 15: normal test (low byte); else a distance threshold, shifted by `H4:330` (bit 0 set: `H4:332`) and the scale |
| `0D`, `1D` | 2 | operand A (low byte), B (high byte); destination fv = command bits 8-10, operation = command bits 4-7 |
| `0E` | 2 (+4) | vertex, axes code; bit 15: four parent-vertex bytes follow |
| `0F`, `15`, `19`, `1E` | 0 | everything is in the command word |
| `10` / `11` | 6 / 10 | three / five words |
| `12` | 2 | vertex in command bits 5-12; the word is the node's text parameter |
| `13`, `14` | 2 | bit number + 1 (0 = test for zero), variable byte |
| `16` | 6 | long of four control points, normal word |
| `17` | 4 | vertex A (byte 3), vertex B (byte 2), threshold word (bit 15 inverts) |
| `18` | 2 + 2n | size word, then pairs of vertex bytes; the list ends at a word whose low byte is `$7F` |
| `1A` | 2 (+14) | variable (high byte; 0 = none), normal; when the variable is non-zero seven colour words follow |
| `1B` | 4 (+4) | as `0E`, plus a word with the colour and a scale offset (constant or frame variable) |
| `1C` | 2 | rotate angle (0 = none) |
| `1F` | 4 + 2k | long (low byte = centre vertex), then k = command >> 5 words |

Skips (`0B`, `0C`, `13`, `14`, `17`) move `(command >> 5) * 2` bytes on from the end of the operands; 0 ends the
list. No model uses a backward skip.

**Variable operands** are bytes in `0D`/`1D`/`13`/`14`/`1A`/`1E`: `$00-$3F` the constant n, `$40-$7F` the
constant `(n & $3F) << 10`, `$80-$BF` object word `+$72 + 2n`, `$C0-$FF` frame variable n (`-$40 + 2n`). The
word forms in `01`, `18` and `1C` use bit 7 as the variable flag and a rotated layout.

**Equipment drawing.** Ships test the equipment long `+$9E` through its low word (`+$A0`): bit 2 scanner (123,
rotated by fv3), bit 3 ECM (121), bit 7 naval ECM (122), bit 4 fuel scoop (120, whose cargo-scoop part needs bit
13). Pylon missiles come from `+$AC`/`+$AE` (one byte per pylon), laser guns from `+$A8` (op `1B` scale = laser
type), the undercarriage from `+$74`, and the hull registration from `+$F6` (string `$3016`, which copies the
text at A2 = object `+$F6` in `ShapeOp_0A`).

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

All drawing goes through `ColourPenTable`. A colour index selects `PenNN_SpanTable`, which has 322 longs
indexed by span width, and those point to eight routines per colour:

| Entry | Widths | Routine |
|---|---|---|
| 0-1 | 0-1 | `PenNN_W0_1`: one word, mask from x |
| 2-17 | 2-17 | `PenNN_W2_17`: one word, or a long across a word boundary |
| 18-33, 34-49, 50-65 | same | `PenNN_W18_33`, `_W34_49`, `_W50_65` (not read in detail) |
| 66-319 | same | `PenNN_W66_319` (not read in detail) |
| 320 | 320 | `PenNN_W320`: the whole row |
| 321 | none | `PenNN_W321`: a second entry into `_W0_1` that plots the mask already in D6 |

Callers use `jsr ([width*4,A0])` with D4 = x, D5 = width, A3 = the row and A1 = the edge-mask table. Each
routine writes the colour's bits into the four bitplanes of `DrawBufferPtr` ($1F40 apart): colour 0 clears
all four, colour 15 sets them. Text has the same scheme with one routine per colour: `GlyphPenTable` lists
`PlotGlyphColour0`-`15`.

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

There are 31 commodities, in the order of `CargoTonnes` (and the names in `Mod44_StringTable`): Water,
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

## Missions

Military and assassination missions are `Mission` records (`$2A` bytes) in `Missions`, at most 6 (`MissionCount`). The layout is in `FrontierTypes.txt`.

**Types.** Byte `+0`'s low nibble is the type, and the high nibble selects the target's title or the installation kind:

| Type | Mission | Advert |
|---|---|---|
| 0 | Assassination for a civilian ("Anonymous") client | "We want … killed" (`$99AD`) |
| 1, 2 | Imperial or Federal kill | `$9856` |
| 3, 4 | Imperial or Federal photograph | `$9854` |
| 5, 6 | Imperial or Federal bomb | `$9855` |

For a military advert the jurisdiction is added to the type (H10:2142, H10:22AE).

**Accepting.** Mod6C fills the record from the selected advert (H10:1B78, H10:20A0), and the origin is `CurrentSystem`. Accepting a photograph fits the camera (equipment bit `$12`). Accepting a bomb mission puts a nuclear missile (`$85`) on a free pylon. A civilian assassination may pay half in advance.

**Arriving in `+2`** (`Contract_Event`, event 2):

- **Kill.** The target ship (kind `$0C`, model `+$E`) is spawned docked at the starport named in `+$12`, if the departure time `+$A`:`+6` has not passed. It leaves at that time (`Traffic_SpawnShip` D7 = 6, H9:5E78). Its name, registration and `+$76` come from `+6`.
- **Military.** The installation (model from `MissionInstallationModels`, name "*" Imperial or "+" Federal, controller Mod7C) is placed on the body named in `+$12`. Its slot goes in `+$E`, and `+$F` = `$FF`.

**Results:**

- A photograph taken within distance class `$0D` of the installation sets `+1` = `$FF` and keeps the closest class in `+$F` (H8:2CF6).
- Destroying the installation sets `+1` = `$FF` (H9:733C).
- Destroying the target ship copies its `+$EE` into `+1`: `$80` if the target was aboard (it boards at the departure time), `$40` if the ship was hit while docked and left without it.

**Settling.** This happens on docking in the origin system `+$26` (`Contract_ResolveMissions`). Payment is `+$10` × 10.

| Type | Outcome | Rating change | Message |
|---|---|---|---|
| Kill | Success | +512 points (type 0, `CombatRatingPoints`) or +12 rank | `$9C27` |
| Kill | Target not aboard | −512, or −1 rank | `$9C28` |
| Kill | Not done after the departure time | −1024, or −5 rank | `$9C26` |
| Military | Done by the deadline day (`+$A`): bomb | +18 rank | |
| Military | Done by the deadline day: film at distance class ≤ 10 | +20 rank, next medal | `$9C2B` "excellent" |
| Military | Done by the deadline day: other film | +16 rank | `$9C2A` |
| Military | Done late | −1 rank | `$9C29` |
| Military | Not done | −5 rank | `$9C26` |

`MissionRewardTables` gives the rank (`$26` Imperial, `$36` Federal), the medal and the sender.

`PlayerReputation` (H4:478, renamed from PassengerReputation) is the advert reputation, not only passengers': it
gates passenger adverts, crew hiring and searchers, and moves with contracts (+1 settled, -2 failed),
donations (+1, or 5 for over 9999), lying to a searcher (-1) and handing a passenger over (-8).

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
`DeleteFileConfirm`, `ReadDirectory`).

The CD32 Internal Memory does not hold the `PackSaveGame` file: it holds the smaller `PackCompactSave` image
that `Files_PackJumpSnapshot` builds at every hyperspace jump (H4:418A, length H4:4186). The file screen's 's'
writes it with `StoreNV("Frontier", "Cmdr")` and 'l' reads it with `GetCopyNV`, so Internal Memory restores
the position at the last jump. `Files_SetLastFile` remembers the last disc file for "Last Saved Position", and
`Files_BumpSaveExtension` steps the two digits of `SaveExtension` after each load and save.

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
- **Attribute record.** Each system's attributes are a `$30`-byte record: `+0` system (long), `+4` population class and market factor A,
  `+5` tech level (0-255: equipment on sale needs EquipmentTable `+$B` ≤ it; prices ×12/11/10/9 at `$B3`/`$CC`/`$EE`),
  `+6` shipyard size A, `+7` law level (0-7), `+8` shipyard size B, `+9` not read, `+$A` bits 6-7 jurisdiction
  (0 none, 1 Empire, 2 Federation) and bits 0-5 government type, `+$B` market factor B, `+$C` 31 market bytes,
  `+$2B` military presence (low nibble Federal, high Imperial), `+$2C` summary (a Mod1C string ID), `+$2E`
  description (a Mod0C string ID). The 7 band records are the defaults: nothing beyond 90 sectors, more trade
  and law towards the core.
  Towards the core, trade, law and tech level rise.

  | Offset | Field |
  |---|---|
  | `+0` | system |
  | `+4` | population class 0–9 ("None registered" … "More than 10 Billion"); also market factor A |
  | `+$B` | market factor B (`MarketFactorA`/`B`, ×2 into `MarketPrice` and `MarketStock` as D0/D1) |
  | `+5` | tech level, 0–255. The equipment shop lists an item when it is at least the item's byte `+$B`; prices and berthing change at `$B3`, `$CC` and `$EE`; 0 means no system view; Mod0C's settlement thresholds use it |
  | `+6`, `+8` | shipyard sizes: 2n+1 ships of each of two kinds per starport. `+6` also sets the pirate count in `Traffic_Populate`, `+8` the arriving and parked traders |
  | `+7` | law level |
  | `+9` | returned in D6 by `SystemAttributes`; no caller uses it (unused in this build) |
  | `+$A` | bits 6–7 jurisdiction (0 none, 1 Empire, 2 Federation); bits 0–5 government type 0–14 (string `$84C9`+n; economy is `$84BA`+n) |
  | `+$C` | the 31 market bytes: bit 7 illegal, bit 3 export, bits 0–2 strength |
  | `+$2B` | military presence: low nibble Federal, high nibble Imperial. The stronger one sets how many military adverts the bulletin board gets, and which rank (`FederalRankPoints`/`ImperialRankPoints`) they look at. |
  | `+$2C` | one-line summary, a Mod1C string ID ("Historic Federal capital. Administration and Tourism.") |
  | `+$2E` | long description, a Mod0C string ID (`$801A` for Sol) |

  Only `SystemAttributes` reads the record; callers that ask for the full profile pass D0 = 0.

## Hyperspace

`Hyperspace_Service` (Mod8C slot 7) takes a command in D0:

| D0 | Does |
|---|---|
| `1` | Can the ship jump distance D1? |
| `2` | Burn the fuel for that jump |
| `0` | Enter a new system: push `CurrentSystem` onto `SystemHistory`, make the new system (`Galaxy_SystemAt` D0 = 0 loads it from Globals+$424 into D6) current and rebuild it (`Hyperspace_EnterSystem`) |
| `3` | Ranges for the shipyard: D1 = a ship model; returns in D1–D7 the range with each of the Class 1–7 hyperdrives (`HyperdriveRangeTable` entries 2–8), 0 where the drive is heavier than the hull's internal capacity (ship data `+$08`) or the range is under 300. The shipyard's ship page (H10:13E8) prints them as "Hyperspace Ranges: Class 1 … Class 7" (`$98FE`). |
| `4` | Nothing calls it. It is a stub that would crash: it returns with A3 still on the stack (H11:33D2, H11:35F2), so `rts` jumps to A3. |
| `-1` | Arrive |

Commands 1 and 2 return D0 = −1 when the jump is impossible. Otherwise they return the following:

- D1: the duration, 7 days × distance / range, in 1/65536 day (`JumpDuration`);
- D2: the drive's range for this hull;
- D4: the fuel needed;
- D5: the range the remaining fuel still reaches (`JumpRange`, the galactic map's range ring).

`HyperdriveRangeTable` is at H11:3464 (Ghidra's `movem` quirk put it at H11:3462). Each 8-byte entry holds the range × hull mass, the drive's mass and its name string. The entries are 0 None, 1 Interplanetary drive (range 0, what `DestroyDrive` leaves), 2–9 Class 1–8 Hyperdrive and 10–13 Class 1–4 Military Drive.

**Mis-jumps.** `Hyperspace_Jump` (Mod8C slot 1) mis-jumps about 1 time in 128, and always when a
"forced mis-jump" flag is set. It sends event `$14` with an outcome drawn from `MisJumpOutcomes`:

| Outcome | Chance | Effect |
|---|---|---|
| 2 | 11 in 16 | a message only |
| 3 | 2 in 16 | the drive is destroyed (`DestroyDrive`): its tonnage less 4 t becomes Rubbish in the hold, and capacity and used tonnage grow alike, so free space does not change |
| 4, 5 | 1 in 16 each | a message only |
| 6 | 1 in 16 | the ship is lost |

The range is `HyperdriveRangeTable[drive class]` / hull mass. The fuel is mass × distance / 20001 + 1
tonnes: hydrogen (`FuelTonnes`) for civilian drives, `MilitaryFuelTonnes` for military ones, which
also add to `RadioactivesTonnes`. An AI ship's fuel check reads its object `+$ED` instead.

`Hyperspace_Jump` sets flight state `$08` and `FlightStateTimer`, and schedules event `$15` as the
arrival. It saves `FinesOwed` for the jurisdiction it leaves in `FinesByJurisdiction` and reloads the
one it arrives in.

It also needs two conditions (H11:3684–3692):

- **A target selected on the galactic map** (`GalaxyTargetSelected` bit 7). Mod1C sets it when a star lies within `$20` of the map centre (H12:21E2) and clears it when none does. Opening the map also clears it, then selects whatever lies under the centre. Centred on the current system, the distance is 0, and command 2 refuses.
- **`PlayerAltitude` ≥ 12,000,000**, which is 12 km. The flight state must also be `$00` or `$48`.

A failed check gives no message: the jump key does nothing. Mod24 draws the hyperspace icon (bitmap H8:32D0 at 272,188) only when all the checks pass (H8:29F2–2A2A): a target selected, state ≤ `$0C`, `PlayerStatusFlags` bit 6, and command 1 in range.

## Cockpit and starport

**Player flight state.** `PlayerFlightState` drives Mod24's slots 3 and 5 through
`Cockpit_FlightStates` (29 entries). Console status words `$8613`–`$8619` name several states.
`FlightStateTimer` is shared by the timed states.

| State | Meaning |
|---|---|
| `$00` | free flight |
| `$04` | autopilot ("Autopilot"): needs equipment bit 5 and a target; the Mod64 AI flies the ship (`Cockpit_PlayerTimers` calls Mod64 slot 6) until it reaches the bay |
| `$08` | the whole hyperspace jump: `Cockpit_InHyperspace` counts the timer down, then `Cockpit_HyperspaceArrive` (arrival cloud, permit check, music) |
| `$0C` | approaching a docking bay |
| `$10`, `$14` | Held at the bay, then `$18` and `Starport_Service` 4. `$10` is used at a hangar port (surface, bit 5 without bit 6) and zeroes `PlayerAltitude`; `$14` at an orbital station (bit 4 only). Both run the same handler (H8:D0C), which pulls the ship towards the port. The only difference: `$14` aims `$10000` units (65 m) along the station's z axis (H8:D42). A manual approach sets the `$70000`-tick timer (H8:CC2); the autopilot path (H8:5AA/5B4) does not. |
| `$18`–`$30` | carried into the bay: bay models `$122` (entrance), `$126` (lift or airlock) and `$120` (hangar), one stage per timer run, sound `$13` at alternate stages |
| `$50` → `$54` | docked: event 5, then docked ("Docked"). A new game starts in `$54` (Mars) or `$60` |
| `$34`–`$40` | the launch: the same bay sequence in reverse |
| `$44` | last launch stage (`Cockpit_LaunchExit`): sounds `$22` and `$13`, then `$6C` (orbital) or `$70` (bit 5 port) |
| `$6C`/`$70` | just launched, until the parent's `+$74` clears; then `$4C`/`$48` |
| `$48` → `$4C` | take-off ("Take-Off"); `$48` → `$4C` above 200 m altitude or when a speed is set (H8:73C), `$4C` → `$00` when the collision flag clears (H8:E0E) |
| `$58` | the player's ship was destroyed: the camera circles the wreck, then the main loop restarts |
| `$5C` → `$60` | landed on an open pad (port `+$118` bit 6), "Landed" |
| `$64` → `$68` | landed away from any port, "Landed (rough)": event `$0E`. Mod94 needs `$68` to drop a mining machine |

The bay sequence draws a temporary object (`Cockpit_DrawBayModel`, H8:1B9E, and the copies inlined in states `$18`
to `$24`) with `+$7B = -1` for an orbital port (port `+$118` bit 5 clear):

| Model | Entry | Is | Drawn in |
|---|---|---|---|
| `$122` | 145 | the docking entrance seen from outside: the station's slot (138) for an orbital port, the surface hangar door (148, with the port's name copied into `+$F6`) otherwise, and the lift model 147 behind it | `$18` (z = `$30000` closing, turned 180°), `$1C` (z = timer × 2), `$20` (turning with the timer: matching the station's spin), `$24`; also after launch (`$6C`/`$70`) receding |
| `$126` | 147 | the lift/airlock box: grey walls, a red warning panel (`$4038`), two advert boards (146) | `$28` (`+$74 = -1`), `$2C` (with `$120` coming into view at z = `$2EA60`); launch `$38`-`$44` |
| `$120` | 144 | the hangar: floor and walls, the bay number in large digits (`+$F6` = '1' + `BayNumber`, string `$3016`), four advert boards, three light strips (font 1, `$4039`-`$403B`) | `$2C`, `$30` (z = timer × 2 to 0); launch `$34` |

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
| 2 | A witness is needed. `Law_FindWitness` always returns the nearest starport; a police ship only shortens the distance that decides whether the crime is seen, and the range grows with `SystemLawLevel`. In a system without a starport no crime is witnessed. |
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

`Law_Tick` launches police in one of two ways, depending on the witness port:

- **A pad port** (`+$118` bit 6). Each second there is a 1 in 4 chance (H11:30CE) that one police ship takes off from a random pad (`Starport_Service` 9 with D7 = 0–3) in AI state 4, attacking at once. This goes on while the port's `+$B2` count lasts.
- **A station or a hangar port.** Up to four police are launched together into the bay (H11:3084) in AI state `$7C`. They wait until the port's `+$9F` bay state is clear, then attack (H9:7010). The port's `+$9F` is set to `$FF` while they wait.

`+$B2` is the port's police stock, (bays + 1) × 8 (H7:6B8).

## Mining

Mod94 runs the MB4 mining machine:

- **Deploying.** `Mining_Service` drops a machine on a planet and assesses the surface (strings `$A211`
  onward: too hot, too cold, sulphurous, water, minerals, metals, precious metals, mined out).
- **Filling.** Each week (event `$10`), every machine in `MiningMachines` moves one unit into its
  hopper, up to 10.
- **Collecting.** Loading the hopper puts the ore in the hold. Picking the machine up
  (`Mining_UpdateMachine`) takes 30 t of capacity and sends event `$17`. Machines in the current
  system are respawned on event 2.
- **Record.** `MiningMachines` holds `$34`-byte `MiningMachine` records (see `FrontierTypes.txt`):
  system (0 = in the hold), hopper units, units left in the deposit, the position, the object slot,
  the prospect result (string `$A202`+n) and the name of the body it stands on, which
  `Mining_FindBodyCallback` matches against object `+$F6`. When every machine is back in the hold,
  Mod94 clears its own event-mask byte and stops receiving events.

## Traffic

- **Populating.** On arrival, Mod64's `Traffic_Populate` creates random numbers of each kind of ship:
  up to four per starport, at most 25 (`Traffic_CreateShip`). Police come from the starports' ship
  lists. `Traffic_PickLaser` gives each new ship the heaviest laser that fits a random share of its
  free capacity, biased by kind.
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
  | `$58` | a mineable rock near the player (`Cockpit_SpawnNearbyRock`, model `$7C`; tumbles, removed at `+$5F` ≥ `$10`) |
  | `$5C` | smoke puff, model `$C2` (`SpawnSmokePuff` H6:CB0: no velocity, non-solid flags `$29`; `TrafficMoveCase_5C` counts `+$7A` down and removes it once `+$5F` > `$D`) |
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

  At a pad port (`+$118` bit 6), a docked ship is drawn and solid: slot flags `$4E` instead of `$02` (H9:5F40). It can therefore be shot on its pad. A hit on a docked ship (AI state `$84`) makes it launch at once (`Traffic_DockedShipHit`, H9:7526).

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

The driver is in chip hunk 3. `VBlankServer` calls `Sound_VBlank` every vertical blank, which runs
one tick of `Sound_Update` unless `SoundDriverBusy` is set.

| Routine | Does |
|---|---|
| `PlaySoundEffect` | D0 = effect (1–39, `SoundEffectTable`); effect `$14` is the icon beep, gated by `OptIconBeeps` |
| `PlaySoundEffectAt` | by distance 0–14 (`EffectDistanceVolume`) |
| `PlaySoundEffectVolume` | at a volume 0–63 |
| `StopSoundEffect` | stops the channel playing effect D0 |
| `StopAllSoundEffects` | stops every effect; the music keeps playing |
| `PlayObjectSound` | an engine-like sound from an object: four `ObjectSoundSlots` whose volume and period go straight to Paula; a slot fades after `$33` ticks without a refresh |
| `PlayMusic` | D0 = track; negative = random from `MusicTracksEnabled` |
| `FadeOutMusicUnlessContinuous` | sets `MusicFadingOut` unless continuous music is on; `VBlankServer` then raises `MusicAttenuation` and calls `Music_PlayNext` at silence |
| `InitSound`, `StopMusic` | start-up; `StopMusic` plays the silent track 9 |

**Channels.** Eight channel records of `$44` bytes: four music records (`MusicChannels`, IDs 1–4) and
four effect records (`EffectChannels`), one per Paula channel. All run through `Music_UpdateChannel`.
While an effect owns a channel, the music record keeps running but writes to `MutedPaulaRegs`, a dummy
register block. `Sound_QueueEffect` restarts an effect on its own channel if it is already playing,
else takes a free channel (AUD3 first) or steals one.

**The stream.** `Music_UpdateChannel` (A0 = channel record, A2 = Paula registers) reads words: above
`$64` a note period, `0`…`$3C` in steps of 4 a command through `Music_CommandTable`:

| Word | Command | Word | Command |
|---|---|---|---|
| `$00` | `Music_CmdHalt` (stay on this word) | `$20` | `Music_CmdRest` n ticks |
| `$04` | `Music_CmdSetInstrument` (14-byte instrument: mode, start, length, loop) | `$24`, `$28` | `Music_CmdEndEffect` |
| `$08` | `Music_CmdNextPattern` (a 0 entry loops the song) | `$2C`, `$30` | `Music_CmdFilterOn`/`Off` (the audio filter, CIA-A PRA bit 1) |
| `$0C` | `Music_CmdSetEnvelope` (volume words to `$FF`) | `$34` | `Music_CmdSetMarker` (nothing reads it) |
| `$10`, `$18` | `Music_CmdSlide`, `SlideOff` | `$38` | `Music_CmdLoop` count, loop, exit |
| `$14`, `$1C` | `Music_CmdVibrato`, `VibratoOff` | `$3C` | `Music_CmdTrackEnd`: `MusicTrackEnded`, then `Music_PlayNext` |

**Effects are streams, not records.** There is no per-effect record of sample, period, volume and
priority. `SoundEffectTable` (`H3:25E0`) holds a stream pointer per effect, and each stream uses the
music format: `SetEnvelope`, `SetInstrument`, then notes (period, ticks), ending with `EndEffect` (`$24`).
The sample is in a 14-byte instrument record (`SoundInstruments`, `H3:99E2`: word mode, long start, word
length in words, long loop start, word loop length; mode 0 records stop after the length). One-shot
samples loop into `SilentLoop` (`H3:26252`). The volume is the envelope: a long whose low word is the
volume held when the list is empty, then volume words to `$FF`. A tick is one vertical blank (50 Hz).

Loudness and priority live in `Sound_QueueEffect`. For effects `$05`–`$0D`, `$23` and `$24`, which
have a single envelope word, it writes the requested volume (`$20` from `PlaySoundEffect`, the
`EffectDistanceVolume` byte from `PlaySoundEffectAt`, 1–63 from `PlaySoundEffectVolume`) over that word,
and ignores a restart that is quieter than the one playing. Effects `$0E`–`$11` are sustained: a
repeat request re-arms the stream's `Loop` count (`H3:226A`, `200C`, `1EE2`, `1D42`) instead of
restarting. Every other effect ignores the volume and restarts. `Music_CmdLoop` decrements its count in
place and nothing else restores it. `$0E` and `$25` (wind) loop back to their own start and only stop
through `StopSoundEffect`.

| No. | Name | Sample (instrument) | Period, ticks | Played by | Evidence |
|---|---|---|---|---|---|
| `$01`–`$04` | object sounds | patched | patched | `Sound_UpdateObjectSound` | slot streams `ObjectSoundStreams` |
| `$05` | explosion | `Sample_Explosion` | 892, 86 | `DamageObject` `H5:2E27E` (target destroyed) | always on a kill |
| `$06` | missile explosion | `Sample_Explosion` | 669, 58 | `Traffic_Explode` `H9:72C4` | missile detonation |
| `$07` | low explosion | `Sample_Explosion` | 1338, 172 | nothing | |
| `$08`, `$09` | boom | `Sample_Boom` | 892, 40 / 1784, 65 | nothing | |
| `$0A` | pulse laser | `Sample_PulseLaser` | 1338, 25 | `ComputeWeaponDamage` `H6:BE6` | weapon classes below 4 |
| `$0B` | beam laser | `Sample_BeamLaser` | 1784, 25 | `ComputeWeaponDamage` `H6:C26` | beam classes |
| `$0C` | undercarriage | `Sample_Hum` slide 892→669, `Sample_Clunk` | 140 | `Cockpit_HandleKeys` `H8:187C`; `TrafficDecideCase_00` `H9:6F38` | toggles `CockpitFlags` bit 1; NPC on approach to a `+$118` bit 4 port (tentative) |
| `$0D` | undercarriage, reverse slide | as `$0C`, 669→892 | 140 | nothing | |
| `$0E`, `$25` | wind noise (two voices) | `Sample_Wind` | 1298–1784 slides, endless | `Cockpit_AtmosphereEffects` `H8:820`/`82A`; stopped by `Cockpit_SpaceEffects`, `Cockpit_AtmosphereEffects`, `PlayMusic`, `Main`, `RestartMainLoop`, `Options_Run` | `OptWindNoise`, `Globals+$256` bit 6 |
| `$0F` | space-station hum | `Sample_Hum` | 3568, sustained | `FlightUpdateCase_50`/`54` `H8:1E76` every frame while docked, volume 8 | `OptSpaceStationSound`; option off stops it (`H9:37C4`) |
| `$10` | model hum (tentative) | `Sample_ScoopHum` | 3568, sustained | shape command `$020F` in model 160 (`H5:DC7A`), a sub-model of models 46, 47, 52, 53 and 180 (180 is inside 54) | `ShapeOp_0F_Sound` |
| `$11` | scooping | `Sample_ScoopHum` | 333 slides, sustained | `Cockpit_CheckSurroundings` `H8:F0E` ($98EF "Fuel Scoops Working"); `TrafficMoveCase_50` `H9:68BA` ($98EE "Scooping … into Cargo Bay") | |
| `$12`, `$13` | bay machinery (identical streams) | `Sample_Hum` then `Sample_Click` | 1338, 187 | `$13`: `FlightPlayerCase_0C` `H8:CCC` (entering the bay), `FlightPlayerCase_18` `H8:DE4`, `Cockpit_LaunchExit` `H8:1CF8`; `$12`: `H8:DC2` (stage timer, Ghidra's `FlightPlayerCase_44`) | alternate bay stages, latched by `CockpitFlags` bit 5 |
| `$14` | icon beep | `Sample_Beep` | 333, 30 | `DispatchHotkey` `H6:592`, `Cockpit_HandleKeys` `H8:1A40`, `Options_SetTimeRate` `H9:343E`, `Options_Run` `H9:3876`, `Comms_SelectMenuItem` `H10:838` | `OptIconBeeps` gate in `PlaySoundEffect` |
| `$15` | target selected | `Sample_Beep` | 227/446 warble, 16 | `Cockpit_TargetIfUnderMouse` `H8:1AB2`, `SystemMap_ClickObject` `H7:5774`, `CommsActionCase_2F` `H10:D70` | each sets `Globals+$2C4` |
| `$16` | message beep | `Sample_Beep` | 1338, 20 | `Comms_ShowMessage` `H10:4F0` | when D7 >= 0 |
| `$17` | model beep (tentative) | `Sample_Beep` | 1784 vibrato, 30 | shape command `$02EF` in model 244 (`H5:103A8`), when a rotation variable's low bits are 0; sub-model of model 216 (inside 157) | |
| `$18` | clunk | `Sample_Clunk` | 781, 10 | nothing | |
| `$19` | ECM | `Sample_Warble` | 3568→1784, 100 | `ActivateEcm` `H6:9D6` | equipment bit 3 |
| `$1A` | naval ECM | `Sample_Warble` | 892, 100 | `ActivateEcm` `H6:9AA` | equipment bit 7 |
| `$1B` | energy bomb | `Sample_Warble` | 227 vibrato, 350 | `DetonateEnergyBomb` `H6:A1E` | |
| `$1C` | shield hit | `Sample_Hum` | 179, 50 | `DamageObject` `H5:2E1DA` | shields absorbed the damage |
| `$1D` | hull hit | `MusicSample2` | 3568 vibrato, 50 | `DamageObject` `H5:2E17E`, `H5:2E1C2` | shields gone, ship survives; or no ship data |
| `$1E` | warning siren | `Sample_Warble` | 669→419 ×8, 112 | `LaunchMissile` `H6:DDA` ($98AD "Incoming Missile"), `TrafficDecideCase_10` `H9:70B0` ($98AC "Ship is Under Attack"), `Options_SetNormalTime` `H9:3322` | |
| `$1F` | big explosion | `Sample_Boom` | 3568, 160 | `DamageObject` `H5:2E2E2` (ship data word +6 >= 10), `Cockpit_ObjectRemoved` `H8:263E` (player's ship destroyed) | |
| `$20` | launch whoosh | `Sample_Whoosh` | 892 slide, 80 | `LaunchMissile` `H6:E1C`, `Cockpit_EjectCapsule` `H8:2096`, `Status_Update` `H11:792` (jettison) | |
| `$21` | hyperspace | `Sample_Hyperspace` | 1338, 130 | `Hyperspace_Jump` `H11:3740` | |
| `$22` | bay whoosh (tentative) | `Sample_Whoosh` | 446, 68 | `FlightPlayerCase_10` `H8:D30` (held at the bay, port `+$9F` = 2), `Cockpit_LaunchExit` `H8:1CEE` | |
| `$23`, `$24` | copies of `$0A`, `$0B` | | | nothing | own envelope words |
| `$26` | comms chirp | `ToneWave` | 16 notes of 3 ticks | `CommsActionCase_04` `H10:CA2`, `CommsActionCase_07` `H10:D5E`, `Law_CommitCrime` `H11:301A` | replies and the police fine message |
| `$27` | camera | `Sample_Click` | 179, 8 | `Cockpit_TakePhotograph` `H8:2D28` | |

Object sounds: `PlayObjectSound` is called only by `Cockpit_MovePlayerShip` (`H8:1450`: type 3, volume
(max thrust − $221) >> 6, period $1AE − volume) and `Cockpit_StopShip` (`H8:13D6`: type 3, volume 1,
period $12C). Types 1 and 2 (`Instr_ObjectSound1`/`2`) are never requested.

**Music.** `MusicTrackTable` (`H3:1772`, indexed from `H3:1762`) has 16 bytes a track: the Aud0–Aud3
pattern lists. A list is longs ending in 0 (`NextPattern` on a 0 restarts it). Patterns use only notes,
`Rest`, `SetEnvelope`, `SetInstrument`, `Vibrato`/`VibratoOff`, `NextPattern` and `TrackEnd`.
`PlayMusic(n)` plays table track n + 1. The order is the "Choose Music From" list (`MusicTracksEnabled`,
hotspots `$91`–`$98`); the opening notes confirm several (track 1 B–C♯–D–E–F♯, track 7 D–F♯–A–A).

| `PlayMusic` | Table | Track | Ticks | Started by |
|---|---|---|---|---|
| 0 | 1 | Grieg, In the Hall of the Mountain King | 7280 | random only |
| 1 | 2 | Lowe, Frontier Main Theme | 8376 | random only |
| 2 | 3 | Mussorgsky, Baba Yaga | 2896 | random only |
| 3 | 4 | Mussorgsky, Night on the Bare Mountain | 6040 | random only |
| 4 | 5 | Lowe, Frontier Second Theme | 8352 | random only |
| 5 | 6 | Wagner, Ride of the Valkyries | 5580 | random only |
| 6 | 7 | Strauss, Blue Danube | 4896 | `Starport_TellPlayer` `H7:191F6` on "Clearance granted" ($98A3) with `OptDockingMusic` |
| 7 | 8 | Mussorgsky, Great Gate of Kiev | 2976 | `Contract_AdjustRank` `H11:11D4` (promotion), `AwardMedal` `H11:124E` |
| (8) | 9 | silence (80-tick loop, `Instr_Silence`) | | `StopMusic` (request 9 directly) |
| 9 | 10 | Main Theme with an intro, fades in (`Music_StartFadeIn`, 19 ticks a step); its lists run on into track 2's | 9823 | `Main` `H5:2BC7E` (unless continuous music), `Intro_Run` `H8:62B4`; plays only if `IntroTrackEnabled` (`H4:29F6`, a copy of the Main Theme's flag) |
| −2 | | random, first draw from 0–5 | | `Cockpit_HyperspaceArrive` `H8:1F94` (`OptMusic` and `OptMusicAfterHyperspace`), `Law_CommitCrime` `H11:303E`, `TrafficDecideCase_10` `H9:70C8` (`OptMusicInBattles`) |
| −1 | | random from 0–6 | | `Music_PlayNext` (continuous music), `Options_Run` `H9:379A` (continuous switched on) |

`RestartMainLoop` (`H5:2BA32`) restarts `CurrentMusicTrack` if one was playing. A fixed track whose
`MusicTracksEnabled` byte is clear becomes a random enabled one. Index 7 is never drawn at random
(`RandomRange(7)` gives 0–6). Only the fallback scan, which takes the first enabled track, can reach it.
Tracks 2 and 10 end through Aud3's `TrackEnd`, while their other lists loop. Track 7's Aud3 ends 80 ticks
before the other three.

The music uses 13 samples (`MusicSample1`–`13`, `H3:9BF2`–`1ABCD`) through `MusicInstr1`–`13`. Effects
use 15 more (`H3:1ABCE`–`260B5`) and `ToneWave`. `MusicSample2` is shared: effect `$1D` plays it.
Unreferenced records: `H3:99F0`, `99FE` (a 10-byte fragment), `9A4E`, `9ADA`, `9B82`, `9B90`, `9BD6`.
Instruments `H3:99E2` and `9A16` are referenced only from setup patterns that no list points to
(`H3:53FE`–`5422`, `H3:3C02`). No stream uses commands `$28`, `$2C`/`$30` (filter) or `$34` (marker). `$00`
appears only as the unpatched period word of the object-sound streams.

`Music_StartFadeOut` (H3:6FE) is dead code: the game fades out through `MusicFadingOut` instead.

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

**Dead code.** Six routines are not reached at all. The search covered every relocated pointer and
raw address in all hunks, PC-relative branches, `lea` and `pea` (8-, 16- and 32-bit), word-offset
tables against every known table base, and fall-through. They carry a plate saying so:

| Routine | What it would do |
|---|---|
| `Music_StartFadeOut` (H3:6FE) | the counterpart of `Music_StartFadeIn` |
| `Unref_H5_1EE8C` | draws a masked 16-pixel image into the front buffer (a software pointer?) |
| `Unref_H5_2AA4A` | a `WaitFrame` that allows one frame per vertical blank |
| `Unref_H5_2B3A6` | the button half of `GetMouse` |
| `Unref_H5_2BF12`, `Unref_H5_2C0A8` | debug prints of a decimal or hex number |

Six others first looked unreferenced. Mod0C's body-class handlers (`SystemGen_Finish*`,
`SystemGen_MakeWhiteDwarf`, ...) are called through a word table by `SystemGen_AddBody`'s
`jsr (H7:C66,PC,A3.w)`, which is now in `JUMP_TABLES`. Every table-driven `jsr` gets a computed-call
reference to each of its targets, so the dispatcher shows up among their callers. A speculative
disassembly of every remaining non-zero undefined range finds no further routine, only three word
tables.

**Types and signatures.** `Tools/FrontierTypes.txt` defines the records read so far (`Object`,
`ModelRecord`, `ShipData`, `Hotspot`, `Commodity`, `Contract`, `CrewMember`, `MiningMachine`) and
register signatures for routines whose inputs and result are known (`GetObjectA0` returns an
`Object *` in A0 from a slot in D0, `DrawText` takes the text in A0, and so on). The apply script
builds the structures in category `/Frontier` before anything else and types the model headers, ship
data, hotspot tables, commodity table, `Contracts` and `Crew` with them. The signatures become custom
storage, while the calling convention stays as computed. Without a signature the decompiler only knows
the stack-based prototype, so a routine that returns its result in A0, such as `GetObjectA0`, used to
decompile to an empty body.

There are 226 signatures. Each lists every register the routine reads before writing it, checked against
the disassembly and following callees. Results were checked against callers. A value returned in several
registers is joined storage: `GetObjectAbsolutePosition` returns a `Position64` in D0-D5,
`MatrixMulVector` a `Vector32` in D0-D2, and `Mul64By32x8` a `u64` in D1:D0. A result that only lives in
the flags (`IsSphereOffScreen`, `Starport_TakeClearance`) is `void`. In engine code, A4 is the object-slot
flag area (`btst (A4,D0.w)`), and the routines that use it list it as an input.

These routines have no signature, because their inputs depend on how they are entered:
- `GetString` and `ExpandStringFromTable`: generated strings read D1, D3, A2 or A3 depending on the case.
- `SetActiveModule` and `BroadcastModuleEvent`: each module handler reads different registers.
- `Traffic_SpawnShip`: the registers it reads depend on the kind in D7.
- `GenerateSector`: it restores A3-A6 from the caller's frame.
- `FillPolygon`: it takes its edge buffer on the stack.
- `RenderModelA0`: it runs the shape interpreter and resets SP.
- `RayWalkHull` and `RayClipConvexHull`: A5 is their collision-program pointer.
- The recursive vertex routines `GetVertexViewPosition`, `ProjectVertex` and `TransformVertex`.
- Shared tails such as `Vector64ToWords` and `ScaleVectorBy32`.

**The labels file is authoritative for names.** A function whose current name appears nowhere in
`FrontierLabels.txt` is renamed to the file's name for that address. A name the file gives at one
address is removed from any other address where it sits as a plain label, so a label can move.

**Every instruction belongs to a function.** The apply script recomputes the body of any function that
has a branch or fall-through into code no function owns. That happens after splits, removed tails or
cleared overrides. It repeats this together with the tail-call pass until neither changes anything. It also
clears junk disassembly inside the data tables listed in `NOT_CODE`. A no-return flag that Ghidra guessed
on a routine containing a return instruction is cleared, along with the call-terminator overrides at its
callers. Only `RestartMainLoop`, `RestartAtIntro` and their jump-table stubs keep the flag. The routines
that reload SP from `MainLoopStack` are found by the script itself.

**Table entries are routines and shared tails are not.** Every target of a word-offset table in
`JUMP_TABLES` becomes a function even when Ghidra had already folded it into the body of the routine
before it, so a fresh import and an old project end up with the same functions. In the other
direction, a `FUN_` that only branches reach (never a `jsr`/`bsr`) is a tail that Ghidra's Shared
Return Calls analysis split off. It is removed, and the branches into it become plain jumps again. A
tail-call override whose target is no longer a function entry is cleared too.

**Decompiler warnings that remain**, all explained:

| Warning | Where | Why |
|---|---|---|
| Globals starting with `_` overlap | ~100 | cosmetic: a typed global inside a larger one |
| Subroutine does not return | 8 | correct: paths into the two longjmp routines |
| Switch is manually overridden | 6 | informational: the overrides above |
| Removing unreachable block | `ShapeOp_1F_Planet` | real dead code: `move.b`, then `asl.w #6`, cannot set bit 15 |
| Removing unreachable block | 7 `GenStringCase_*`, `Galaxy_SystemAt2` | the case entries fall through into one shared tail at H5:270e0, whose first instruction comes before them; `Galaxy_SystemAt2` enters with D0 = 2 and pops that back into D3, so its `cmp.w #2,D3; bne` at H12:1bc0 is never taken from there. The blocks belong to modes 0 and 1: `Galaxy_SystemAt` branches into the shared body at H12:1b46 and decompiles them |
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

- `CheckCollisions` (H5:28476) gives `CollideObjects` the absolute position of A0 instead of A0 − A1 for two objects in the same parent's frame whose `+$45` (rotating-frame) flags differ, so such pairs never collide. A3 = A1 is set up as for `GetObjectRelativePosition` (H5:21ED4), but `GetObjectAbsolutePosition` is called. Probably a bug; how often it bites in play is untested.
- Mission `+1` for a kill is `$80` or `$40` from the target's `+$EE`; what else can change a docked target's `+$EE` is unread.
- What models 160 and 244 are (they carry the only shape `Sound` commands, effects `$10` and `$17`), and
  whether `$22` belongs to a port type (`+$9F` = 2).
- Text: what draws `$4000`-`$4003` ("CORE", "SYSTEMS", "IMPERIAL SYSTEMS", "YOU ARE HERE"; the galactic map
  uses AuxModelTable models with the same words), the side effect in Galaxy's `$8400` path (H12:264A), and
  where Mod54 name kinds `$10` and up are used.
- Models: the 1-4 four-byte records between a ship's command list and its collision program (no reader found);
  entries 39 and 65; entries 128, 165, 206, 223, 224 and 235 have no reference; the scenery identities 99,
  102-104, 106 and 125 are tentative.
- The unit of jump distances (300 is probably 3.00 light years), the other bits of H4:3B5, the port's `+$9F`
  bay state, and AI state `$7C` beyond "police waiting in the bay".
- Sound: the high word of the envelope header (channel `+$3E`, never read) and the two longs at H3:2680/2688.
