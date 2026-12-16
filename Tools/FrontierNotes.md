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
| 1 | Event mask: bit 0 = per-second tick (slot 10); other bits pick events, see below |
| 2 | Non-zero: call slot 3 every frame |
| 3 | Non-zero: call slot 4 (draw) every frame |

**Slots**

| Slot | Called by | Purpose |
|---|---|---|
| 0 | `InitModuleTable`, `InitGameState` (D0 = phase 0–4) | init/reset |
| 1 | `DispatchHotkey` | activate (hotkey pressed) |
| 2 | `BroadcastModuleEvent` | event, D0 = event number |
| 3 | `UpdateModules` | per-frame update |
| 4 | `DrawModules` | per-frame draw |
| 5 | `UpdateAllObjects` | update one object the module controls (object byte `+$5E` = module number) |
| 7 | direct calls `jsr $20(a4)` | main entry point |
| 8 | `SetActiveModule` | close; called on the screen being replaced |
| 9 | `GetString` | string lookup for IDs `$8000 | n<<9 | index` |
| 10 | `UpdateModules` | tick, D0 = whole game seconds elapsed |

**Events**

`BroadcastModuleEvent(D0)` calls slot 2 of each module whose mask has the matching bit:

| Event | Mask bit | Sent when |
|---|---|---|
| `$0F` | 3 | new day |
| `$10` | 4 | every seventh day |
| `$17` | 5 | — |
| `$12` | 6 | — |
| any other | 1 | `$15` at the scheduled time, `3` on (re)start, `1`, `2`, `$13`, `$14`, `$19`, … |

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
| 13 | Mod74 | | Portrait (tentative): draws a face from a seed for Mod6C's contacts |
| 14 | Mod7C | F3 | Status screens, game over |
| 15 | Mod84 | | Law: crimes and fines |
| 16 | Mod8C | `h` | System arrival / hyperspace; keeps the last three systems |
| 17 | Mod94 | | Mining and prospecting |

## Text

Strings are referenced by 16-bit IDs:

| ID range | Source |
|---|---|
| below `$3000` | `CoreStrings` |
| `$3000`–`$3FFF` | Generated by code (numbers, names) through `GeneratedStringTable` |
| `$4000`–`$7FFF` | The table at `StringTable4000Ptr`, normally `DefaultStrings4000` (ship names, map labels) |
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
| `+$B8` | hull strength (hull mass × 4) |
| `+$EA` | free capacity |
| `+$F2` | fuel in the drive (`BurnFuel` refills it from cargo hydrogen) |

**Routines:** `SpawnObject`, `FreeObject`, `CopyObject`, `ObjectMoveBy`, `ObjectIntegrateVelocity`,
`SetObjectThrustClamped`, `ForEachObject`, `ForEachOnScreenObject`, `FireWeapon` and `LaunchMissile`
(the last two tentative).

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
| `+$00` | forward thrust |
| `+$02` | reverse thrust (negative) |
| `+$04` | gun mounts |
| `+$06` | hull mass |
| `+$08` | internal capacity |
| `+$0E` | name string ID in the `$4000` table |
| `+$14` | standard drive; negative means fitted, with its mass from `DriveMassTable` |

The 41 records that have a name are labelled `Model_<name>`: mines, missiles, the escape capsule,
the shuttle and lifter, and the fighters and traders from the Eagle to the Lynx Bulk Carrier. Each
has a `ShipData` type applied.

## Player state

| Global | Meaning |
|---|---|
| `PlayerObjectSlot` / `PlayerObjectPtr` | the player's ship |
| `Cash` | tenths of a credit; `NewGameSetup` sets 1000 = 100 Cr |
| `CargoCapacityTonnes` / `CargoUsedTonnes` / `FuelTonnes` | the hold |
| `CurrentSystem` / `SystemHistory` | packed galactic coordinates; three previous systems |
| `StartPosition` | 1 Ross 154, 2 Mars, 3 Lave |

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

## Still open

- Confirm that Mod74 draws the comms/bulletin-board face (it is called only from Mod6C with a seed).
- The `$4000+` IDs above the ship names.
- Events `$17` and `$12`, and event-mask bit 2.
- Most of Mod24 (cockpit) and Mod6C (starport).
- The render tree and primitive routines behind `DrawRenderList`.
- The shape bytecode in the model records.
- Galaxy generation in Mod1C.
