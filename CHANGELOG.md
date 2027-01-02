# Changelog

## [Beta 129.15] - 2027-01-02

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 129.14; Breeze.nro changed. Use it with [Breeze Studio 0.34](https://github.com/tomvita/Breeze-Studio/releases/tag/0.34) (`pc_app.zip`, `pchost_0.9q.zip`, `emuhost_0.7n.zip`).
- **Fixed: Breeze works with Atmosphere's own dmnt again**, without the gen2 fork. Cheats and memory stopped working there in every version since 121.02.
- **PC connect:** `search next` takes `ba%`, the new RoughlyB of Breeze Studio 0.34.

## [Beta 129.14] - 2026-12-27

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 129.13; Breeze.nro changed. Use it with [Breeze Studio 0.33](https://github.com/tomvita/Breeze-Studio/releases/tag/0.33) (`pc_app.zip`, `pchost_0.9p.zip`, `emuhost_0.7m.zip`).
- **Fixed: HOME could stop opening Breeze until a reboot** when the Switch slept with Studio's virtual controller connected. Breeze gives the controller back before the HOME daemon closes it.
- **PC connect:** `type <keys>` types into Breeze's keyboard; Studio's Screen tab uses it, see the [PC connect app](./docs/pc%20connect%20app.md).
- **Lichii-breeze:** ready for its next version, which shows Breeze see-through over the game and takes the PC keyboard as Breeze's buttons.

## [Beta 129.13] - 2026-12-26

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 129.12; Breeze.nro changed. Use it with [Breeze Studio 0.32](https://github.com/tomvita/Breeze-Studio/releases/tag/0.32) (`pc_app.zip`, `pchost_0.9p.zip`, `emuhost_0.7m.zip`).
- **Faster start:** Breeze no longer copies the game's code or makes an update kit by itself, and cheats load at once.
- **Game Information > Prepare update kit** (`-`) does it when you want it. Press it **before** you update a game whose cheats you want moved. See the [guide](./docs/cheat%20move%20guide.md).
- **The copy of the code** is right with cheats on: Breeze puts back what the loaded cheats replaced.
- **Settings > Update kit reminder** (off by default): the Cheats screen says when the game has cheats but no kit.
- **PC connect:** `cheatupdate prepare`, `state` and `stop`.

## [Beta 129.12] - 2026-12-25

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 129.11; Breeze.nro changed. Use it with [Breeze Studio 0.30](https://github.com/tomvita/Breeze-Studio/releases/tag/0.30) (`pc_app.zip`, `pchost_0.9o.zip`, `emuhost_0.7m.zip`).
- **Search:** a new step for a bar without a number. **Roughly** keeps values that are now A to B percent of their last value (40 and 60: about half), **RoughlyB** of the value in the file marked as B. Both are on **LESS cycle**, after `<A`. Not run on a Switch yet.
- **PC connect:** `search next` takes the same as `%` and `b%`.

## [Beta 129.11] - 2026-12-24

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 129.10; Breeze.nro changed. Use it with [Breeze Studio 0.29](https://github.com/tomvita/Breeze-Studio/releases/tag/0.29) (`pc_app.zip`, `pchost_0.9n.zip`, `emuhost_0.7l.zip`).
- **Cheats:** one that the cheat VM can't run is not turned on, and Breeze names it with the reason; it used to stop every cheat after it.
- **Cheat update:** no "moved" for a word that was dumped under a cheat unless the instructions around it are the same.
- **Unity:** the function and field maps carry their game version; one of another version is refused, and the Unity menu says to build it again.
- **Search:** when a search has finished, B reads Done and ends it (it only paused, so Continue search opened the old one again). An empty `==*A` or `==**A` search suggests `u16`, then `u8`.
- **PC connect:** `fs ls` sends the files' times.

## [Beta 129.10] - 2026-12-20

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 129.09; Breeze.nro changed. Use it with [Breeze Studio 0.26](https://github.com/tomvita/Breeze-Studio/releases/tag/0.26) (`pc_app.zip`, `pchost_0.9m.zip`, `emuhost_0.7k.zip`).
- **PC connect with Breeze Studio on a Switch:** a reply of many lines went out one line per send, and with Studio's connections each send waited about 80 ms for one of the 3 socket sessions: `maps` (1491 lines) took 49-123 s instead of 0.3 s, and Studio's Edit source about 3.5 minutes. Long replies (`maps`, `cheats`, `holds`, `refs`, `xref`, `chain`, `search`) now go out in one piece, and Breeze asks for 8 sessions (`stats` shows `bsd_sessions`). With Studio open: `maps` 0.1 s, `peek` 0.00-0.02 s (was up to 0.24 s), Edit source 3 s.

## [Beta 129.09] - 2026-12-19

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 129.08; Breeze.nro changed. Use it with [Breeze Studio 0.25](https://github.com/tomvita/Breeze-Studio/releases/tag/0.25) (`pc_app.zip`, `pchost_0.9m.zip`, `emuhost_0.7k.zip`).
- **Cheat update:** an off cheat that clears a slot in another cheat's cave now moves with that cave (it could land 8 bytes past the slot, Castlevania: Belmont's Curse 1.1.4).
- **Cheat update:** with cheats for several old builds in the folder, the move takes the highest game version, not the last row of `codedump.txt` (Castlevania: Belmont's Curse 1.1.5 got 1.1.0's cheats instead of 1.1.4's).

## [Beta 129.08] - 2026-12-16

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 129.07; Breeze.nro changed. Use it with [Breeze Studio 0.24](https://github.com/tomvita/Breeze-Studio/releases/tag/0.24) (`pc_app.zip`, `pchost_0.9m.zip`, `emuhost_0.7k.zip`).
- **Unreal profile scan:** it could take the wrong place for an object's name, so every object, the World included, read "None" (The Invincible in Lichii). A name index 0 now counts as "None" whatever number follows it, so that place no longer wins. A game scanned before keeps the old value in `ue_profile.ini` until it is scanned again (Main > Unreal, press twice to force it).

## [Beta 129.07] - 2026-12-16

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 129.06; Breeze.nro changed. Use it with [Breeze Studio 0.23](https://github.com/tomvita/Breeze-Studio/releases/tag/0.23) (`pc_app.zip`, `pchost_0.9l.zip`, `emuhost_0.7j.zip`).
- **Cheats that put the game's value back:** a pointer cheat can carry an off value, in a block that never runs after its code (`C046E5E0` ... `20000000`). Turned off on the Cheats screen, Breeze reads the cheat's chain again and writes the value once ("Off: value put back"). Breeze Studio 0.23's Make cheat fills it in (**Off value**); other cheat tools skip the block. See the [Breeze Studio guide](docs/breeze%20studio.md#objects).
- **PC connect `cheats off` and `cheats state <id>:off`** now put a code patch's instructions back, and write the off value, as the Cheats screen does; before, a code-patch cheat turned off this way stayed in the game.
- **object_names.txt** can name a class outright (`class M+8E54E60 Monster`), for a game with no names in memory.
- **Engine scan** tells a Unity Mono game from an IL2CPP one by which has more hits (each game is scanned again once), and the **IL2CPP map** also writes `il2cpp_shared_functions.txt` (the names of code several methods share).

## emuhost 0.6 - 2026-11-25

- emuhost is released with Breeze Studio from now on: `emuhost_0.6.zip` on [Breeze Studio 0.09](https://github.com/tomvita/Breeze-Studio/releases/tag/0.09), always on the [latest Breeze Studio release](https://github.com/tomvita/Breeze-Studio/releases/latest). 0.5 stays in Beta 129.04. 0.6 has the new shared core: pointer scans keep every route, and `chains` reads many pointer chains in one request.
- The copies of the PC app and Breeze Studio in this repository's root (`pcconnect*.py`, `breeze_unity.py`, `breeze_studio.py`, `studio/`) are gone: they had stopped at Studio 0.06. Take `pc_app.zip` from the [latest Breeze Studio release](https://github.com/tomvita/Breeze-Studio/releases/latest).

## [Beta 129.06] - 2026-11-23

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o), sys-ftp and emuhost (0.5) as 129.04. Breeze.nro changed. The PC tools are released on their own now: use [Breeze Studio 0.06](https://github.com/tomvita/Breeze-Studio/releases/tag/0.06) (`pc_app.zip`, `pchost_0.6c.zip`).
- **Attributes (GAS):** Main > Unreal > Attributes > Make cheat finds an attribute's cap under more names (`MaxHealth`, `CurrentAmmo` with `MaxAmmo`, `HealthPower` with `MaxHealth`), not only `HealthMax`, so the cheat keeps it at its cap.
- **Unreal names on PC heaps** (shared core): the profile scan no longer takes the top half of a pointer for UObject's name; on Revenge of the Mage through pchost every class had been "None_<n>". Nothing changes on a Switch.
- **Breeze Studio 0.06:** Objects > **(attributes, GAS)** lists the player's attributes and makes cheats from several at once, with an off cheat each and a Try that checks them on the game. See the [Breeze Studio guide](docs/breeze%20studio.md#objects).

## Breeze Studio 0.05 - 2026-11-23

- Breeze Studio is now released on its own, at [Breeze-Studio](https://github.com/tomvita/Breeze-Studio/releases); each Breeze release note names the Studio release to use with it. [0.05](https://github.com/tomvita/Breeze-Studio/releases/tag/0.05) needs no new Breeze (beta129.04 or later): pchost 0.6 for Unity games on the PC, Find chain for Unity in the Objects tab, has field marks the fields, Unreal maps and sets on the PC.

## [Beta 129.04] - 2026-11-22

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 129.03; Breeze.nro differs only in its version. New: **pchost** (`pchost_0.5.zip`); changed: the PC tools (`pc_app.zip`) and emuhost (`emuhost_0.5.zip`: the same as 0.4, except that the Unreal map logs it writes show whole 64-bit addresses).
- **pchost: Breeze Studio on a PC game.** A small program that attaches to a 64-bit Windows game, as emuhost does to a game in an emulator: Search, Objects (Unreal), Memory, Bookmarks, Cheats, Engine, Watch and Code work on it. Start it with no name to pick the game from a list, or with part of its name (`pchost elliot`). Checked on The Adventures of Elliot (Unreal Engine 5.6): the maps, the player through Objects, an infinite HP cheat. See [PC Connect](docs/pcconnect.md#pchost) and the [Breeze Studio guide](docs/breeze%20studio.md#pc-games-pchost).
- **Watch, Break and trace on a PC game:** who reads or writes an address, breakpoints that hold one thread, step, over, out and trace, on the PC's four debug registers (the game's code is never written). Quit pchost with Ctrl+C or by closing its window, not from the Task Manager while a watch or breakpoint is on.
- **Studio's Code tab reads x86-64:** functions from the exe, calls named, `[rip+X]` resolved, Callers, and registers `rax`..`r15`.

## [Beta 129.03] - 2026-11-22

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 129.02; Breeze.nro, the PC tools (`pc_app.zip`) and emuhost (`emuhost_0.4.zip`) changed.
- **Breeze Studio with emuhost:** the Code tab's instruction watch (**F8**: which addresses a line uses, how often, a hold for one of them) and **Memory used** work on a game in a stock emulator; emuhost runs the watch itself, stopping the game for a moment at each run, and takes it off after 20,000 runs. **Step** and **Run** no longer stick on a line a data watch is watching.
- **emuhost writes a cheat's code once a pass:** two cheats writing the same instruction (one patching the other's cave) had stopped the game 96 times a second in Disney Dreamlight Valley; now 3. Quit emuhost with Ctrl+C or by closing its window: it takes its breakpoints out.
- **C4 key cheats:** Studio's "What it does" reads Breeze's C4 key condition as the buttons it waits for, and a code-patch cheat wrapped in a C4 key gets the game's code back when turned off (Breeze, Studio, emuhost).
- **Studio:** Cheats > **Make cheat...** makes Breeze's recipe cheats (`make_cheat.ini`) on the PC; the instruction watch pane resizes, numbers its rows, has **Show as**, and takes a new offset on Refresh. See the [Breeze Studio guide](docs/breeze%20studio.md).

## [Beta 129.02] - 2026-11-21

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 129.01; Breeze.nro, the PC tools (`pc_app.zip`) and emuhost (`emuhost_0.3.zip`) changed.
- **Code-patch cheats you can turn off:** a cheat that patches the game's code keeps the game's own instructions in a block at its top that no cheat VM runs (`C046E5E0` ... `20000000`, then the patches). Breeze puts them back when it is turned off, in three steps like an ASM cheat (on; off with the patch still working, green; off with the game's code back), so no separate "restore" cheat is needed and one cheat can patch many places. Turn off all puts them back too.
- **Making them:** ASM Explorer > **Patch into cheat** (ZL+B) adds an instruction to such a cheat; Cheats menu > **Merge into** moves a cheat's patches into another and turns older patch cheats (and their "- restore" cheats) into the new kind. Both work in a loaded module too (`04010000` cheats), when the master code sets R1.
- **For players without Breeze:** Write Cheat to atm adds a "<name> - restore" cheat after each of these; Breeze's own cheat file stays without them.
- **Breeze Studio:** a **Workbench** tab follows one address from its value to the code that writes it (the value live, who reads or writes it, the instruction with Patch this instruction and Hook here, the cheats that touch it); right-click any address in any tab for the same menu (Work on this address, Memory, Code, Field view, Watch, Pointer chains, Copy); Code > **Patch this instruction**; the Cheats tab shows ASM cheats as ASM, has a number and a kind column, Merge into, Load from SD, and Off puts patched code back; Watch shows where each access was called from; Search has Inc N+; the version is in the title bar, the open tab is blue, tabs detach into windows. See the [Breeze Studio guide](docs/breeze%20studio.md).
- **emuhost 0.3:** a version number (`emuhost --version`); patched code goes back when a code-patch cheat is turned off; tested on Eden (built from its source on November 15 2026). The klass scan no longer runs for ever when the heap runs past the last mapping.
- **Fixed:** a patch made with Patch into cheat was lost when Edit Cheat was left afterwards; messages on the Cheats screen and in ASM Explorer were replaced at once by the button's help text.

## [Beta 129.01] - 2026-11-18

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 129.00; Breeze.nro, the PC tools (`pc_app.zip`) and `emuhost.zip` changed.
- **Pointer chains in seconds (Breeze Studio, games in an emulator):** Memory tab > right-click > **Find pointer chains to here** lists the chains from main to a value (Fast Fusion: 39 GB read in 6.7 s; the same search made of one `refs` per address took about five minutes). **Keep only chains to here** after a game restart drops the chains that broke; **Make cheat** writes one as cheat lines. Served by the Lichii fork and emuhost (`ptrscan`, see [PC Connect](docs/pcconnect.md)); not on a Switch yet.
- **Names for a game Breeze does not know:** a small `object_names.txt` in the game folder says how the game's objects name their class. Breeze's Class field then opens the object by name (`sPlayer [named]`) with the cursor on the value, and Studio's Memory tab reads `sPlayer+20 coins`; **Label this field** (Studio) names a field for both. Checked in an emulator, not yet on a Switch.
- **Breeze inside an emulator keeps game folders by title id**, the folder the emulator's PC connect and Studio use; on a Switch the setting is kept. The emulator hosts send the game's name to the PC app's Files and Studio, so the PC folder is named after the game, and **Save to SD** starts the cheat file with Breeze's `[Breeze ...]` line and your signature.
- **Studio's Search** shows Breeze's mode names (`[A..B]`, `<A..B>`, `[A,B]`, `SAME` ...) and the whole list without scrolling.
- **cheatvm module** (MyNXCheats): a header or signature line takes no cheat slot, as in Atmosphere; the menu shows in Fast Fusion.

- **Added after publishing: `emuhost.zip` replaced (November 19).** A game no longer freezes with emuhost attached (with the GDB stub on, the emulator stops a game that reads memory that is not there, and emuhost left it stopped: BALL x PIT 1.308 froze 15 s after boot). emuhost uses the emulator's own SD folder, so cheat files already there are found; every cheat starts off unless `toggles.txt` turns it on; a cheat file copied in or edited while the game runs is read again; the game's name comes from the emulator's window, so the PC folder is no longer `TID_<title id>`. See [PC Connect](docs/pcconnect.md#emuhost). `pc_app.zip` replaced too: Studio's pointer chains show every chain's value, keep earlier scans (**Scans**), and **Go to where it lands** works on any row.

## [Beta 129.00] - 2026-11-16

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 128.12; Breeze.nro and the PC tools (`pc_app.zip`) changed.
- **Breeze Studio:** one window on the PC with a tab for each job, for a Switch beside a PC: Breeze's screen (the PC app), Search (any number of searches side by side), Cheats (list and editor), Bookmarks (Breeze's own, live), Objects (a Unity game's classes and objects by name), Watch (who touches an address, what code ran, which fields are used, which methods run), Code and Files. The header says whether Breeze is in front of the game, which stops it. See the [Breeze Studio guide](docs/breeze%20studio.md).
- **More in Studio:** Engine and Memory tabs; right-click links between tabs (a search candidate or memory row to a watch, a bookmark, Memory or the object that holds it); Objects for Unreal games, with Build map, Find chain and Make cheat; the Cheats tab writes a cheat out in words, with Jump to target and Jump to ASM; Code has Memory used, Pause and Run. The guide ends with a whole cheat made this way (Overcooked! 2's round timer). These were run against an emulator host, not yet on a Switch.
- **Unity 2017 games** (the older IL2CPP class layout, e.g. Overcooked! 2 1.0.0): Build and the maps found no classes before; now 9,439 classes and 20,539 methods. Checked in an emulator, not yet on a Switch.
- **PC connect:** `caps`, `search` and `bookmark list / add / delete` on the Switch; six clients at a time (three before); the game's name and version in `meta`; a PC tool's address may be `ip:port`. See [PC Connect](docs/pcconnect.md).
- **Map builds stop the game and read through a cache:** the Unity menu's function map 201 s -> 119 s and field map 154 s -> 70 s on Warhammer Survivors, with identical maps; the Unreal menu's exports and scans do the same. The game runs again when the build ends.
- **Lua ASM master:** per-path cheats use R15, not R0, so they no longer redirect the ASM hooks that run after them.
- Breeze writes how long each start-up step took to `switch/Breeze/startup_times.txt`.
- **ASM cheats on Switch 2 code:** Add ASM failed on a hook at a function's first instruction (`pacibsp`, which the assembler does not know); the replaced instruction now goes back into the cave as it is. The Cheat composer's script starts with comment lines saying which registers the cave may use without saving them, and whether it may change the flags. Checked in an emulator, not yet on a Switch.
- **More in Studio:** Code has an instruction watch (F8: every address an instruction uses) and **Hook here** (make an ASM cheat at a line, with the free registers, assembled on the PC; needs `pip install keystone-engine`); Objects has **Show this field in rows of**, Breeze's Extract, so a list of objects reads as their names, sharing the picks with Breeze's field view both ways. Not yet tried on a Switch.

- **Added after publishing: `emuhost.zip`.** Breeze's PC tools for a game in an emulator on the PC: turn on the emulator's GDB stub, start `emuhost.exe`, connect the PC app or Studio to `127.0.0.1`. It stays open from one game to the next. Tested with Lichii and Eglantine (Eden has the same stub but was not tried; Ryujinx is not supported). ASM cheats need an emulator that drops its copies of written code: Lichii, Eglantine from Performance build 7, Eden from November 15 2026. See [PC Connect](docs/pcconnect.md#emuhost).

## [Beta 128.12] - 2026-11-09

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o), sys-ftp and PC app as 128.11; only Breeze.nro changed.
- **Unreal profile picks the right world pointer:** when more than one static holds the world, the one the game's code uses most wins, not the lowest address (Godzilla: Destroy All Monsters Melee Remastered got a scratch copy that read 0 outside battles). A saved profile that no longer resolves is scanned again by itself.
- **Unreal 5.6 offsets read by name:** the profile search reads the route from the world by property name before guessing offsets from older Unreal versions.

## [Beta 128.11] - 2026-11-05

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o), sys-ftp and PC app as 128.10; only Breeze.nro changed.
- **More cheats move after an update:** a pointer cheat rooted at a class's TypeInfo variable with only a static field after it, and a patched instruction that takes other registers in the new version (the patch gets the new registers, marked to check). Black Widow Recharged 1.0.1 -> 1.0.2: 29 moved, 1 to check, 0 not moved (was 25 / 0 / 5).
- **Assist move (Cheats menu):** places the cheats a move left behind. X lists the game's function in the new version with the likely line selected, or where a class's variable is now; Y types an address; + puts every ready cheat back into the cheat file where it was and fills the cheat source file's missing names. See [A cheat that did not move](docs/cheat%20move%20guide.md#a-cheat-that-did-not-move).

## [Beta 128.10] - 2026-11-03

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 128.09; Breeze.nro and the PC app changed.
- **Saving cheats after the game crashed** no longer crashes Breeze or shelves the cheat source file: Write Cheat to file says "Nothing saved" when there is no game.
- **The function map outside Overlay mode:** Breeze builds a Unity game's function map by itself only in Overlay mode, behind the game. In other modes Game Information's kit line now says `needs the function map: Unity > IL2CPP map > Build (X)`, and a map built there writes the kit again at once. See step 4 of the [cheat move guide](docs/cheat%20move%20guide.md#before-you-update).
- **PC app:** Connect... remembers the last 10 Switches with a name for each (double-click or Enter to switch), switching works without restarting the app, and every window opens in the centre of the screen. See [PC connect app](docs/pc%20connect%20app.md).

## [Beta 128.09] - 2026-11-02

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 128.08; only Breeze.nro changed.
- **Make cheat can't write to another version's addresses:** a `make_cheat.ini` holding addresses must name this build (`; build <BID>`), or it is refused. A `{name}` with no value stops the make. A move comments out `requires_script`, whose script still has the old addresses, and a recipe it could not fully move stays refused. See make cheat recipes.md.
- **Moving cheats when Breeze was opened during the game's load:** Minecraft Dungeons II went from 0 moved / 9 not moved to 3 moved / 5 to check / 1 not moved. The memory map is read again when a move or an Unreal tool starts.
- **Unreal tools after an update:** a `ue_profile.ini` from another version is noticed and the game is scanned again, instead of saving a wrong UWorld and a function map of junk names.
- **Cheat move guide:** corrected (a cheat not moved is left out of the new file), new sections on cheats that did not move, Make cheat recipes and the `[audit]` list. Menu list: the move's row.

## [Beta 128.08] - 2026-10-30

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 128.07; only Breeze.nro changed.
- **More cheats move on native games:** Toy Story 3 1.0.1 -> 1.0.3 moves all ten cheats (was 8). A value no code reaches by its own address (a slot in an array) moves with the statics around it, marked to check; a cave pointing at a string that moved by an odd amount finds the string by its bytes. Kits carry only the string's length and hash.
- **A kit even with cheats loaded at start:** a word is taken as patched only when it holds a value a loaded cheat writes there now, so Cult of the Lamb got its kit.
- **A moved cheat file names your game version** in its first line, not the old one.
- **Game Information shows the update kit:** a new last line says when the kit is waiting for the code copy, being written, written or up to date, and both lines now update while the screen is open. Wait for both before you update a game; see the [cheat move guide](docs/cheat%20move%20guide.md).
- **Cheats from another language's release:** copy the other title's `kit_<BID>.bin.gz` into your game's folder and open the Cheats screen; ZL+ZR+X moves its cheats (Japanese ほの暮しの庭 -> English Village in the Shade, 9 of 9). Two cheats' caves sharing a word no longer send one cheat's hook into the other's cave.
- **Unity games build their function map by themselves** when they have cheats: behind the game, after the code copy, a few minutes (Teradea about 4). A move needs the old version's method names; without them Teradea left 22 of 81 cheats behind and moved one hook into a copy of its function. Without that map a hook found by its code alone is now marked to check, and the kit is written again once the map exists.

## [Beta 128.07] - 2026-10-29

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 128.06; only Breeze.nro changed.
- **Names kept when a cheat is made:** Make cheat (Memory Explorer, field views, the Unity menu) saves the cheat file and records the fields the cheat goes through, so a game update finds them by name even when the cheat's chain is empty at a later start. It does not save over a cheat file that is not loaded.
- **Unreal games:** after an update, pointer cheats get their field offsets by property name, as on Unity (Moadra: two moved fields put back by name, the file identical to the real one). A field whose type changed is marked to check.
- **Add ASM warns** about what an update could not move: a hook in a function the game has copies of (Rigidbody's get_position is in Teradea 41 times), numbers that look like addresses, a page read with LDUR / STUR. Warnings only.
- **Update kits:** Breeze writes `kit_<BID>.bin.gz`, what a move needs about that version, with none of the game's code in it. Get Latest Cheat, with no cheat for your version, installs a kit of an older one from MyNXCheats; then ZL+ZR+X moves its cheats. A kit copied into the game folder by hand works too. From a kit alone Teradea's update moves exactly as from the saved code.
- **Cheats in a game module (Tales of Eternia's GameNative)** are no longer moved into main: kept as they are when the module is the same build, listed as not moved when it changed; the module master is made again for the new version.
- **Make cheat writes its chain into the cheat source file** with named fields (`name = 0x58 field Owner.field`), and an update gives those names their new offsets. See cheat source.md.
- **Native games that export their functions:** code the update moved is found by its function's name (not yet tried on such a game).
- **The move is faster:** about 32 s instead of 51 s on Teradea; `cheat_update.txt` gives the time of each stage.

## [Beta 128.06] - 2026-10-28

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 128.05; only Breeze.nro changed.
- **Move cheats from earlier build (Cheats, ZL+ZR+X):** after a game update the move is an action with a progress box, no longer done at every start (it took about 25 s with nothing on screen). It loads the moved cheats when done.
- **Code found by its method name (Unity):** functions the update rewrote, or left in identical copies, are placed by `Class::Method+offset`; a match outside the method of its name is corrected. Breeze keeps an earlier version's function map for this (`codedump/il2cpp_functions_<BID>.txt`). Harvest Moon Echoes of Teradea 1.3.0: all 81 cheats moved (73 moved, 8 to check; before, 22 were left behind and one hook went into the wrong function).
- Cheat flags kept in the game's bytes stay aligned when those bytes move by an odd amount; every use of a cave's ADRP page is rewritten, also through a copied register; split hooks get their cave's new first word; another cheat's value inside a cave moves with the cave (Teradea's move speed).
- **Make cheat recipes and the cheat source file move too:** `make_cheat.ini` gets the new addresses (an old Give item recipe wrote into the game's data and crashed it), Make cheat refuses a recipe file made for another version, and the source file gets the new `[build]` section.
- **What the move left behind is listed:** `cheat_update.txt` ends with every old address still found in the game folder's text files.
- When cheats can be moved, the Cheats screen no longer downloads cheats for the new version by itself (they would take the place of yours); the status line says what to press. Y still downloads.

## [Beta 128.05] - 2026-10-27

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 128.04; only Breeze.nro changed.
- **Faster start on Unity games with cheats:** 128.04 recorded the cheats' field names at every Breeze start (about 1.1 s on Graveyard Keeper 2); it now records only when the cheats changed or something is still unnamed. The function map is built only once per game version.
- **Cheat update after cheats were removed without restarting the game:** their bytes stay in the game's code. The update now compares the code with the clean copy Breeze saved and moves the code cave cheats anyway (before, none of them moved).

## [Beta 128.04] - 2026-10-27

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 128.03; only Breeze.nro changed.
- **Cheat update, Unity field names:** Breeze records the class and field name of every offset your pointer cheats go through (`codedump/il2cpp_<BID>.txt`, at each attach), and after an update finds the same fields in the new classes. A class that gained fields no longer leaves cheats quietly wrong. A root that is a class's own TypeInfo variable is found through another root. PC connect `cheatupdate names` records on demand.
- **Cheat update, rebuilt hooks:** when the code around a hook changed, the hook is found by its function (function starts from `.eh_frame`, now saved with every code dump), lined up instruction by instruction and checked both ways. Graveyard Keeper 2's update: all 12 cheats moved (before, 1 moved cleanly and 6 came out wrong).
- Add ASM: a hooked `bl`, `b`, `adrp` or `cbz` keeps its real target in the code cave.
- Unreal Engine 4.22 (Disaster Report 4): names, objects and the field map are read right.
- Games with Epic Online Services (Absolum) are no longer reported as Unreal Engine.

## [Beta 128.03] - 2026-10-26

- Same gen2 fork (v0.21), HOME daemon (SwitchU 1.2.0o) and sys-ftp as 128.02; only Breeze.nro changed.
- **Cheat update on Unity games:** pointer cheats now follow a game update too. Breeze finds a fixed address's new place by a majority of the game code that loads it, sampled from all over the code. Kong Survivor Instinct's update: all 20 cheats moved (the first try left the 9 pointer cheats behind).
- Code caves with a gap the cheat fills while it runs move in one piece, a cave with two hooks keeps both, and register stores into a cave move with it.
- The cheat update works with the cheats already in dmnt: a code cave of a loaded cheat no longer matches every place it looks for (before, Kong moved 0 of 20 that way).
- **Code saved while cheats were on:** Breeze lists the words the loaded cheats write (`codedump/patched_<BID>.txt`) and the update takes the game's originals from the cheat file, or marks the cheat to check. A later start without cheats loaded (hold L as the game starts) saves a clean copy by itself.
- Cheats loaded from the file wait about 10 seconds while a game version's code is saved, once per version, with the progress on the Cheats screen. Closing Breeze meanwhile loads them first.
- Unreal Engine 5.6 (Moadra): Rescan objects finds every object and its properties again.

## [Beta 128.02] - 2026-10-25

- **Needs the v0.21 gen2 fork:** Settings > Install gen2 fork, then reboot. The HOME daemon and sys-ftp are the same as 128.01.
- **Launch for gen2** (Games, **ZR+Y**): starts a game with gen2 on it, held before its first instruction. Press HOME and Breeze opens Break and Trace there: set breaks, step or Continue, and catch code that only runs while the game starts up. PC connect `gamestart <title id> held`. See [Break on a game's start-up](docs/break%20on%20game%20start.md).
- **Launch** on Games has a key of its own: **ZR+X**.
- Breeze started while the game is stopped at a break now loads the game (main, cheat list); before, it showed main as 0.
- Break and Trace shows real addresses for code below the game's main module instead of `M+0xffffffff...`.
- gen2 fork v0.21: GDB `monitor wait application` is fixed (it failed while the cheat engine ran); not yet tried on a console.

## [Beta 128.01] - 2026-10-24

- Same gen2 fork (v0.20) and HOME daemon (SwitchU 1.2.0o) as 128.00; only Breeze.nro changed.
- **Overlay at start:** with the Home toggle on Overlay, the controller now reaches Breeze as soon as it starts over a game. In 128.00 the buttons did nothing in Breeze until HOME was pressed twice.
- **Faster start in Unreal games:** about a second less on every start and restart (FINAL FANTASY RESONANCE: 2.0 s to 0.8 s).

## [Beta 128.00] - 2026-10-24

- Same gen2 fork as 124.07 (v0.20). The package's HOME daemon is SwitchU **1.2.0o**: install it from Settings for the overlay change.
- **Cheats follow a game update:** for a game with cheats, Breeze saves each game version's code in the game folder (`codedump/`, in the background). When the game is updated and the new version has no cheats, Breeze moves the old version's cheats to it by itself and the Cheats screen loads them; `cheat_update.txt` says what moved and what did not. Well Dweller's update: 28 of 28 moved. PC connect `cheatupdate` does it on demand.
- **Overlay from the start:** with the Home toggle on Overlay, Breeze started over a game opens as the overlay, not full screen (needs the 1.2.0o daemon). See [HOME toggle and overlay](docs/home%20toggle%20and%20overlay.md).
- **Toggle overlay pause** (ZR+Y on Focused Actions, L+ZR): pauses or runs the game under the overlay at once and keeps the choice for the next HOME.
- **sys-ftp:** new FTP commands `HOME` (starts Breeze after a game restart), `MEM` (memory pools and the largest programs) and `KEY` (presses buttons, e.g. `KEY A` for the user picker). PC connect `ftp <command>`, and the PC app's **System...** window, which works without Breeze. See [PC connect](docs/pcconnect.md).

## [Beta 127.02] - 2026-10-23

- Same gen2 fork as 124.07 (v0.20).
- **Cheat source file and the list stay in step:** renaming a cheat in Edit Cheat renames it in the `.ini`; folders you arrange in the list become the units in the `.ini` (`unit = none` for a cheat kept loose); a hand-edited `.ini` wins over the list. See [Cheat source](docs/cheat%20source.md).
- **Build follows a changed `hook =`:** the old site gets the game's code back and the cheat keeps its place in the list.
- The `[code cave]` folder no longer keeps the pieces of removed cheats.
- **PC connect:** when the virtual pad gets no player slot, the reply says why, and `gamepad borrow` (automatic from the PC app) sends its input through the real controller; `pcconnect.log` records the pad. See [PC connect](docs/pcconnect.md).
- FINAL FANTASY RESONANCE cheats in MyNXCheats (WIP): encounter rate, move speed, teleport to the map cursor, moon jump.

## [Beta 127.01] - 2026-10-23

- Same gen2 fork as 124.07 (v0.20).
- **Get Latest Cheat from TomVita:** when a game has no released cheats, Breeze loads the ones committed to MyNXCheats so far and says "WIP loaded": work in progress, maybe unfinished or untested.
- **Cheat source fixes:** a unit rename no longer nests folders; Build moves a cave that grew too big; two mods of one name are reported instead of mixed up; `Gil earned` values stay on next to a `Gil` mod; Shelf Discard also removes the cheat's mods and the names only it used; Import adds to the existing build section. See [Cheat source](docs/cheat%20source.md).
- **ASM Check** accepts `mrs` / `msr nzcv`.
- **Breezehand 0.10.4** reads these cheat files (code caves, mods) and finds the game folder as Breeze does.

## [Beta 127.00] - 2026-10-22

- Same gen2 fork as 124.07 (v0.20).
- **Cheat source file:** one `<TitleID>.ini` per game holds the source of its ASM and pointer cheats; addresses that change with a game update are names in a section per game version. Cheats menu: Import scripts to source, Install from source (ZL+ZR+Y), Shelf. See [Cheat source](docs/cheat%20source.md).
- **Split ASM cheats:** a cheat from the file is a guarded hook in the list; its cave code sits in a `[code cave]` folder that Breeze writes itself, with an `(off)` cheat for other cheat managers.
- **Cheat composer** (was the ASM Composer) edits a cheat of the file in place: Name address (ZR+X), Build (ZR+B), Make mod (ZR+Down), Key (ZR+Right). Build checks that a grown cave has room and finds it a new place if not.
- **Mods:** a value in a cheat becomes a list of cheats, one on at a time (`Move speed = 2.0`), with labels (`Set clock 6:00 AM`). Edit Cheat on a value changes the list; clearing it removes the mod.
- **Shelf:** a cheat of the file deleted from the list is kept; Restore puts it back where it was.
- **PC app: Cheat source** editor for the same file (Check, Listing, Build, Name address, Make mod, Shelf). New app file: `pcconnect_source.py`.
- **Diagnostics** (Main, ZR+R): the facts for a problem report; Write to file saves `/switch/Breeze/diagnostics.txt`.

## [Beta 126.00] - 2026-10-20

- Same gen2 fork as 124.07 (v0.20). Install the SwitchU daemon **1.2.0n** for the Nintendo applets below.
- **Games** (Main, `ZR + X`): your installed games with icons, last played first, so Breeze can be the HOME screen on its own (SwitchU's Breeze first). A launches a game, or goes back to the running one; launching another while one runs asks before closing it. X closes the running game after a warning. Minus shows details, ZL + Y searches, R switches grid / list, L toggles airplane mode (Wi-Fi), Plus opens Nintendo's applets (Controllers, Change Button Mapping, Album, Mii Maker, Internet connection, Add user).
- With Jump to Last Menu on and no game running, Breeze opens on Games.
- **Fixed:** a game started from homebrew showed an old picture of another game while it loaded.
- **Fixed:** a PC that went to sleep while connected over PC connect could hang the Switch later.
- **Fixed:** Breeze could crash at start while the PC app was showing its screen.
- **PC app:** the screen is about twice as fast (`capture ahead`): up to 18 fps on Breeze's menus, 9 with a game in front. The fps box goes to 30.
- **Field view:** Make cheat on an Extract row makes the cheat for the extracted value; a cheat made from another screen shows on the Cheats screen at once, also with folders.

## [Beta 125.06] - 2026-10-18

- Same gen2 fork as 124.07 (v0.20).
- **Make cheat** (Cheats menu, `R + ZL`): makes cheats from a recipe and a table that a cheat maker puts in the game's folder (`make_cheat.ini` and a `.tsv`). Search, filter, mark rows, and make one cheat or one per marked row. A helper cheat the recipe needs is installed from its script if missing. First recipe: give any item in Harvest Moon The Winds of Anthos. See [Make Cheat Recipes](docs/make%20cheat%20recipes.md).
- **Fixed: Assemble all ASM** could crash the game (every rebuilt cave got the previous cheat's original instruction), and each run pushed the caves further up. It is now safe to run again and again.
- **Fewer split ASM cheats:** caves up to about 125 instructions stay one cheat.
- **Assemble all ASM moves caves that have no script**, when the move is safe: it lists them, and moves them if you press it again within a minute. **Relocate Code Cave is removed**; its key `R + ZL` is now Make cheat.
- **Unity field view:** a game's own structs inside an object (a date, a time) open into their fields, once the field map is built. Const fields are no longer shown.

## [Beta 125.05] - 2026-10-16

- gen2 fork v0.20 rebuilt on Atmosphere 1.12.1; reinstalling it is optional.
- **Games with code in a module** (Tales of Eternia Remastered): ASM Explorer names the module's functions and Function Up / Down steps through them; Code watch lists and watches the module's functions; watch rows name callers in the module. Game information's engine analysis reports each module on its own.
- Breeze.nro is about 700 KB smaller, with searches as fast as before.

## [Beta 125.04] - 2026-10-15

- Same gen2 fork as 124.07 (v0.20).
- **Games with code in a module** (Tales of Eternia Remastered): the automatic master code takes R1 from the system loader's records, so it works every time; the cheat makers that use R1 and code caves were fixed for such games.
- **Fixed:** cheat lines like `580F3100` (type 2 and 3 with a second register) were decoded with the wrong register in the cheat text, the trace and Jump to target.

## [Beta 125.03] - 2026-10-15

- Same gen2 fork as 124.07 (v0.20).
- **PC app: Decompile** (F6 in the disassembler) shows the function as C beside the listing, made by Ghidra's decompiler on the PC. The first time it offers to download and set up Ghidra and Java (Windows, about 740 MB). The C follows the listing; a double-click on a call opens it. New app file: `pcconnect_decomp.py`. See the [PC App Guide](docs/pc%20connect%20app.md#decompile).
- **PC app disassembler on Unreal games:** function names (there were none), and every call target opens as its own function.
- **Unreal:** C++ virtual functions are named from class vtables as `Class::vf_<slot>` in code watch, method watch and the disassembler. Method watch reads Unreal names.
- **PC app:** Connect... changes the address and code without a restart; starting the app again brings the open window forward (tick Multiple instances for more).
- **PC app disassembler** (added after publishing, in the re-uploaded `pc_app.zip`): the mouse's back and forward buttons go Back and Forward.

## [Beta 125.02] - 2026-10-14

- Same gen2 fork as 124.07 (v0.20).
- **Unreal object view: the pointer chain by name.** The bottom line shows how Breeze reached the object, by property name: `GWorld > OwningGameInstance > LocalPlayers[0] > PlayerController > Pawn > HPComponent`. It comes from the object browser, a bookmark, or Open on a pointer row.
- **Unreal: Find chain** (ZR+Down in the object view) searches back from the object to a static slot in main or to the GWorld route, and lists that route first. Use chain hands it to Make cheat; Bookmark saves it. A few seconds a search on ENDER LILIES.
- **Breezehand watch overlay 0.10.3c** in the package: works with the v0.20 fork again (it said "version mismatch"), names a Breeze field, method or code watch with its total instead of misreading it, and turns L3+Y off for those.

## [Beta 125.01] - 2026-10-14

- Same gen2 fork as 124.07 (v0.20).
- **Fixed:** a list could be drawn empty, or with its cursor off the screen or past the end (a title like "71/18"), after a screen changed its rows: opening a class and going back, a filter, a search, another saved result. Fixed for every list screen.
- **Fixed:** Code watch said "No function matches" on Unreal games. It now reads the Unreal function map: classes like `/Script/Zenith.HPComponent`, Search by name, and one row for the Blueprint script interpreter. Only functions Unreal knows by name are watched.
- **Fixed:** Jump to target and Trace cheat (Edit Cheats) opened Memory Explorer without the pointer chain when the cheat's last line was a type 0 write such as `044F0000 00000110 000000C8`.
- **Code watch:** Back from a class's functions returns to that class.
- **PC app debugger:** in the Float view, a double-click changes one value of a vector register. Take the new `pcconnect_asm.py`.
- **PC connect:** `dbg reg v<n> <low> <high>` writes all 128 bits.

## [Beta 125.00] - 2026-10-13

- Same gen2 fork as 124.07 (v0.20).
- **Fixed:** an ordinary watch started from the gen2 menu after a code watch started another code watch instead, and after a change of game this could freeze the game (beta124.05 to 124.08). If a game froze this way, restart it once.
- **Code watch on any game.** A game with no function map (native C or C++) is watched from its unwind table: functions are `func_<offset>`, grouped by the block of code they sit in.
- **PC app: Text view.** Breeze's screen as text: 400 rows at once, every action as a button, the screens you came through side by side, Find, Filter, Copy and Save. See the [PC App Guide](docs/pc%20connect%20app.md).
- **PC app: Disassembler** (needs `pip install capstone`): a whole function at a time with calls, branches and data addresses worked out, the function list, Callers, and the last code watch's result.
- **PC app: Debugger**, in the disassembler window, on Break and Trace's breakpoints: Break, Run to, Step, Over, Continue; registers (general and float), stack, and memory in seven formats.
- **PC connect:** `action`, `rows` with a stack depth, more in `state`, quicker change events, `dbg`.

## [Beta 124.08] - 2026-10-13

- Same gen2 fork as 124.07 (v0.20).
- **GameMaker: from a memory search to a cheat.** In Memory Explorer, **Class field** (ZL+ZR+Y) on a value opens the object that owns it, with the cursor on that variable; Make cheat works from there. A global opens at once, an object's variable after a sweep of the heap (about 5 s on Well Dweller). See the [GameMaker walkthrough](docs/gamemaker%20walkthrough.md).
- **Code watch: Search** (ZL+R): watched functions by name, words separated by spaces, all must match. See the [Code watch walkthrough](docs/code%20watch%20walkthrough.md).
- **Fixed:** Mark in a code watch did nothing with the Home toggle on Fast restart.
- **Fixed:** a field view could show a pointer chain left over from another object.
- **Fixed:** the GameMaker button on Main is lit only on a GameMaker game.
- **PC connect:** `codewatch search`, `gmvars objects`, `gmvars owner`, `gmvars open`, `gmvars last`.

## [Beta 124.07] - 2026-10-12

- **Needs the new gen2 fork (v0.20):** Settings > Install gen2 fork, then reboot.
- **Fixed:** a method watch or code watch running when the console went to sleep left its breaks in the game's code, and the game crashed when one of those functions was next called (beta124.04 to 124.06). The watch now cleans up when it is cut off, and Breeze keeps what it changed and repairs it whenever a watch starts or stops. If the console slept during a watch on an earlier version, restart the game once.
- **GameMaker: Make cheat** on the variables screen. A global gets a pointer cheat through the Make cheat screen; an object's variable gets a hook on the object's Step event (`gmobj_<object>`, Add ASM once) that holds the value on every instance.
- The variables screen shows each variable's offset and id; **Class field** in the gen2 menu opens a captured GameMaker object's variables.
- **PC connect:** `gen2 repair`, `gen2 watch <address> x<n>`.

## [Beta 124.06] - 2026-10-12

- For **GameMaker** games exported with the YoYo Compiler (YYC). Same gen2 fork as 124.05.
- **Main > GameMaker:** the game's global variables by name with live values; Edit value, Filter, Sort, Open on a struct.
- **Code watch** works on GameMaker with no preparation and lists by game object.
- **Watch methods**, then **Field view of object**, opens an instance's own variables by name (walking speed, jump height and the like).
- GML function names show in ASM Explorer on GameMaker games without a map made on a PC.
- **PC connect:** `gmvars`, `prep gm_functions`.

## [Beta 124.05] - 2026-10-12

- **Needs the new gen2 fork (v0.19):** Settings > Install gen2 fork, then reboot.
- **Code watch** (gen2 menu): a one-shot break on every function in the game's function map. The game stutters for a few seconds while the code that runs all the time is found, then plays at full speed. **Mark**, do one thing in the game, and the classes with a function called for the first time are listed, the most first.
- **Select** on a class lists its functions with their first callers; **Watch methods** hands the class to the method watch, which gives the live objects.
- Stop writes `code_watch.txt` in the game's folder: every called function in order.
- **PC connect:** `codewatch`.

## [Beta 124.04] - 2026-10-11

- **Needs the new gen2 fork (v0.18):** Settings > Install gen2 fork, then reboot.
- **Watch methods:** which methods of a class are ever called, by whom and on which object. Each live method stops the game once; **Field view of object** opens the object a method was called on.
- **Break on one object:** Break and Trace can stop only when a method runs for one instance (**Break on pinned object** in a class's Methods list).
- Field and method watches are kept when stopped; **Pre results** / **Next results** step through them, and the gen2 menu has **Field watch** and **Method watch** buttons. **Expand screen** on both.
- Fixed: **Sweep unseen** with nothing found yet stopped the running field watch.
- **PC connect:** `prep`, `files`, `gen2`, `fieldwatch`, `methodwatch`, `instances`, `probe`, `xref`, `cheats state`; `breeze_unity.py` works on a Unity game by class and field name.

## [Beta 124.03] - 2026-10-11

- **Needs the new gen2 fork (v0.17).**
- **Watch fields:** from a field view, gen2 watches a whole object and lists the fields the game reads or writes as it happens. **Sweep unseen** goes on checking the rest at full game speed.
- The box over the game lists the fields as they are found.

## [Beta 124.02] - 2026-10-10

- **Make cheat** (Memory Explorer, ZL + Down): a cheat from the pointer chain for one value, or a loop over an array (every enemy); write always, only where above or below a value, or copy another field.
- Fixed: a secondary search on candidates saved from the Unity menu crashed Breeze.

## [Beta 124.01] - 2026-10-09

- **Game input:** PC connect drives a virtual controller on the Switch.
- **PC app:** play the game with the PC keyboard or an Xbox-style controller; HOME, Screenshot, Album and Record.

## [Beta 124.00] - 2026-10-08

- **Game files:** Breeze reads the running game's own files (RomFS) through the system, with no keys and no dump tool. A game is allowed once and Breeze reopened with HOME twice.
- **Unity without dump.cs:** Class Link, Descendent, Dump.cs and Load field view answer from Breeze's IL2CPP maps. **Il2Cpp** and **Launch dumptool** are removed from Main.
- **Save snapshots:** copy a game's save with a picture, and restore one, through Atmosphere's save redirect to the SD card.
- **PC app:** Stop game, Start game, save controls and a two-panel file manager. PC connect serves three clients.

## [Beta 123.11] - 2026-10-07

- **Dynamic view:** the action panel shows the buttons of the shift keys you hold (none, ZL, ZR, ZL + ZR). New built-in **Dynamic** layout.
- Built-in layouts are shown in green and cannot be overwritten.
- Many shortcuts added or moved so that every one can work.
- Engine scan recognises Pixel Game Maker MV and Luau.

## [Beta 123.10] - 2026-10-06

- Title-name game folders work for games with Japanese names; bundled sys-ftp updated to match.
- The overlay responds while the game is in front.
- **Cheat folders:** rename, cut and paste a folder on the Cheats screen.
- **ASM cheats:** the cave is written before the branch, and Toggle Cheat has three stages (on, off with the hook left in, off with the original instruction back).
- **Main:** Exit is renamed **hbmenu** and moves from B to ZR + B.
- Long lists page one screenful (11 rows) at a time; field views refresh on their own.

## [Beta 123.09] - 2026-10-03

- Fixed IL2CPP field maps and field views that lost most of a class's fields.
- Unity: a component's field view lists the other components on its GameObject; row filter for long field views.

## [Beta 123.08] - 2026-10-02

- **Jump to target** runs the whole cheat as a dry run. New **Trace cheat** lists every hop, read, compare and write.
- Godot games: Find chain walks the object graph from the root.
- Unity Find chain: GameObject steps, lasting chains, and a reason when nothing is found.
- PC connect: cheat commands, pointer tools, two clients. New **Breeze PC** app.

## [Beta 123.07] - 2026-10-01

- Unity: Instances include subclasses; Search maps takes several words.
- Overlay mode shows in screenshots.

## [Beta 123.06] - 2026-10-01

- Unreal Engine 5 games without a version banner are recognised; UWorld Explorer reads the chain instead of guessing it.
- Browse UE Objects lists every object. New **Attributes (GAS)** view.

## [Beta 123.05] - 2026-09-30

- Fixed three bugs in the Unity dictionary view: Make cheat on `_count`, Extract through a dictionary, and value types in a fresh session.

## [Beta 123.04] - 2026-09-30

- **In-app keyboard:** copy, cut, paste and undo with ZL as a modifier; STR and WSTR formats.
- **Copy stack** shared by the keyboard and the Memory Explorer, kept across restarts. New **Copy address**; Address to A and Value to A removed.

## [Beta 123.03] - 2026-09-30

- **Game information** reports the engine and its version, the scripting language, middleware, renderer and SDK version.
- The engine scan and the code cave floor are measured once per game when Breeze attaches.

## [Beta 123.02] - 2026-09-29

- **Add ASM** can place a code cave below main (nnrtld). Jump to target, Jump to ASM and the disassembly understand these caves.

## [Beta 123.01] - 2026-09-28

- Find chain reaches values in a dictionary, behind a generic singleton and through an interface field.
- Match by Extract, and **Make cheat (scan)** for lists the game reorders.

## [Beta 123.00] - 2026-09-26

- **Unity menu:** usual suspects, map search, singletons and instances with a pointer chain to each.
- **IL2CPP field map:** every field of every class with its offset and type.
- Field view reads statics from the right block.

## [Beta 122.03] - 2026-09-24

- Download menu reworked: each check button turns into its install button; new **Install / Update Sphaira**.
- Fixed downloads that stopped working until a reboot, and Add Bookmark in the Memory Explorer's u8 view closing Breeze.

## [Beta 122.02] - 2026-09-23

- **PC connect:** a PC on the same network can see and drive Breeze and read the game's memory without stopping the game.
- **Built-in focus layouts:** Player, Beginner maker, Advanced maker and Engine tools, with a choice on first run.
- Fixed sys-ftp using up the Switch's clock objects.

## [Beta 122.01] - 2026-09-22

- **HOME daemon** button in Settings installs and manages the daemon without the SwitchU menu. New **Breeze first** setting.
- Fixed a crash when opening the Break and Trace view.

## [Beta 122.00] - 2026-09-22

- Break and Trace **Registers** screen reworked: separate X and V pages, new formats, every part of a V register editable.
- **Restart Breeze** in the Focus Menu, which now tracks the layout file in effect.

## [Beta 121.02] - 2026-09-21

- Disassembler and Break and Trace unified into one **ASM Explorer**.
- Normal mode keeps the programmed button order; Simple Menu and Full Menu buttons removed from Main.
- Settings: Reset general settings, Backup and Restore custom shortcuts; one-step **Reinstall gen2 fork**.

## [Beta 121.01] - 2026-09-19

- Tesla / Ultrahand overlays work alongside Overlay mode.

## [Beta 121.00] - 2026-09-17

- **Overlay mode:** Breeze is shown on top of the running game, with HOME to show and hide it.
- Fixed a crash at the end of installing an update.

## [Beta 120.00] - 2026-09-15

- **Rebase** carries cheats to a new version of the same Unity game.

## [Beta 119.01] - 2026-09-15

- Install SwitchU fork always installs the newest release.

## [Beta 119.00] - 2026-09-15

- **HOME toggle:** HOME switches between Breeze and the game, with tomvita's SwitchU fork as the HOME menu.
- Downloads and installs wait on a progress screen.

## [Beta 118.07] - 2026-09-14

- Class field opens the object the cursor is inside; Function Up stops at every function; loadable modules supported.

## [Beta 118.06] - 2026-09-13

- Field annotations reach the native C++ field view; a struct RTTI cannot see can be declared.

## [Beta 118.05] - 2026-09-11

- Static fields are recognised by their type; Class field works inside a static block.

## [Beta 118.04] - 2026-09-08

- The Lua detector finds the Lua state where it lives, on a progress screen; large tables open.

## [Beta 118.03] - 2026-09-06

- Gen2 attach and detach no longer reset the cheat VM. New **Reset CheatVM** button.
- A failed attach no longer freezes the game.

## [Beta 118.02] - 2026-09-04

- Lua paths are resolved in native code, shared by every Lua cheat.

## [Beta 118.01] - 2026-09-03

- Lua: self-resolving cheats accept keys that are not array indexes and values that are not always there.

## [Beta 118.00] - 2026-09-03

- **Lua tool** for games that keep their data in a Lua state: browse by name, bookmarks that are paths, cheats that survive a game restart.

## [Beta 117.02] - 2026-08-31

- Trimming the node map is a scan with progress; label lookups are much faster; the label list is paged.

## [Beta 117.01] - 2026-08-27

- Fixed the Gen2 method label naming the caller instead of the row.

## [Beta 117.00] - 2026-08-27

- **Add field label** and **Class field** on the Candidate, Bookmark and Jump Back lists.
- Gen2: **Add method label** and **View caller**. Jump Back: node list pages and **Trim** by label.

## [Beta 116.02] - 2026-08-26

- Fixed Assemble all ASM packing caves above an off cheat and losing cheats with no script.

## [Beta 116.01] - 2026-08-26

- **Unreal Engine 4.16 - 4.22** support.

## [Beta 116.00] - 2026-08-25

- **GameMaker** cheats from a shared hook (**Make GM cheat**).
- Code caves are allocated from the cheats themselves; new **Code Cave Map**; Assemble all ASM rebuilds and packs every cheat together.

## [Beta 115.00] - 2026-08-23

- Pointer searches no longer store the paths they find, so deep searches do not run out of memory.
- Free memory is measured and a search stops before it fails; **Rewind to depth**; a saved map resumes the whole search.

## [Beta 114.02] - 2026-08-22

- Pointer chains keep their depth; Extract works on a class without `dump.cs` and over more than one hop.
- Jump Back: **Land on class**. Assembler save guard.

## [Beta 114.00] - 2026-08-20

- Field view reads a list of objects, shows strings, and walks arrays of objects with the right stride.
- Faster IL2CPP function map build; enum names without a dump.

## [Beta 113.00] - 2026-08-20

### Added

- Added native C++ function discovery from script binding tables, with a searchable Script functions list and `script_functions.txt` export/cache.
- Added native function boundaries from `.eh_frame_hdr` and recovered AAPCS64 parameter shapes for ASM Explorer and virtual method lists.
- Added native C++ class-field resolution through Itanium RTTI, including inheritance, virtual methods, inferred field types, and interior-pointer targets.
- Added persistent `class_field_hints.txt` and `ue_version.txt` caches to make later class-field visits faster.
- Added improved Unity array-of-struct and dictionary inspection, including resolved element layouts and generic key/value types.

### Changed

- Function Up/Down now chooses the nearest boundary across every available map and uses synthetic names only when no real name exists.
- Class field resolution tries the lightweight native RTTI path before an expensive Unreal scan for unknown engines.
- Unity static-field views can resolve and pin static blocks, navigate pointer rows, and create cheats from static fields.
- AOB file names are sanitized when cheat labels contain key-hint glyphs or filesystem-reserved characters.

### Fixed

- Fixed `key hint to file=0` leaving conditional-key glyphs in some saved cheat names.
- Fixed Make AOB and Make AOB M failing to create files for labels containing key hints or invalid filename characters.
- Fixed pointer-width field hints hiding the class or interior offset of the pointed-to object.

See [the beta113.00 release note](release%20note%20113.00.md) for workflows, generated files, implementation details, and limitations.

## [Beta 110.00] - 2026-08-18

### Added

- Added a graph-driven Unreal object browser with class filtering, paging, class summaries, deep scanning, and pointer-chain bookmarks.
- Added `ue_field_map.txt` with nested struct expansion and inherited-property ownership.
- Added validated object and class-summary caches for reuse while the same game process remains active.

### Changed

- Reworked Unreal field traversal around `UStruct::PropertyLink` for reliable own and inherited property discovery.
- Added runtime `FFieldVariant`, field-name, field-offset, `FNamePool`, and broader Unreal version detection.
- Simplified the Unreal entry menu so UWorld Explorer performs profile scanning and root resolution on demand.

### Fixed

- Fixed blank or inconsistent Unreal field names caused by per-node offset guessing and stale saved name-pool addresses.
- Fixed function frame locals and unrelated UObject slots being mistaken for object properties.
- Fixed object-browser navigation continuously resetting its selection and expand state.

See [the beta110.00 release note](release%20note%20110.00.md) for controls, generated files, and limitations.

## [Beta 109.01] - 2026-08-17

### Changed

- Runtime IL2CPP method browsing, type resolution, and function-map generation now run a lightweight Klass scan automatically when `Klass.dat` is missing or stale.
- Automatic discovery skips the slower Klass instance scan and reuses valid class data when available.
- Updated runtime status and error messages for automatic Klass discovery and outdated maps.

See [the beta109.01 release note](release%20note%20109.01.md) for workflow details.

## [Beta 109.00] - 2026-08-17

### Added

- Added live IL2CPP method browsing with names, addresses, flags, return types, and parameters, without requiring `dump.cs`.
- Added on-device `il2cpp_function_map.txt` generation for ASM Explorer function names and Function Up/Down navigation.
- Added navigation from parameter and return types to runtime class field and method views.

### Changed

- ASM Explorer Detail can open the owning runtime class and select the current method when using a runtime-generated function name.
- Improved Klass name-cache performance with bulk string reads.

### Fixed

- Fixed the Klass name cache becoming latched empty when accessed before a Klass search.
- Fixed automatic cheat download validation and database fallback when no URL cheat is available.
- Fixed opening Focused Actions from the Candidate menu causing a spurious file-open error.

See [the beta109.00 release note](release%20note%20109.00.md) for usage and compatibility details.

## Tutorial Help System

### Added

- Added context-sensitive topic tutorials and selected-button Action Help throughout Breeze.
- Added ZR then A as the ordered global help toggle, with underlying input blocked while help is open.
- Added persistent per-menu tutorial state and a separate Focused Actions tutorial context.
- Added dedicated Sysmodule help, including runtime On/Off semantics and `sys-ftp-breeze` configuration guidance.

### Changed

- Main Menu Help now opens the Main Menu tutorial.
- Moved Prerelease updates from the legacy Help screen to Settings.
- Renamed unclear Gen2, JumpBack, ASM Composer, and Cheat Editor actions; see [release note tutorial help.md](release%20note%20tutorial%20help.md).
- Excluded the Gen2 fork Title ID `010000000000D609` from Sysmodule Manager.

## [Beta 108.7c] - 2026-07-16

### Changed

- Renamed the simplified and complete action views to **Focused Actions** and **All Actions**.
- Reworked the Focused Actions manager so all management controls are always visible. **Switch action view** is now the top-left and initially selected control.
- Added four-column, full-screen customization with `A` toggle, `-` cut, `+` paste, and `B` finish controls.
- Added optional Training mode for learning actions as they are used without clearing or switching the current view.
- Made layout saving and focus clearing operate on only the menu currently being managed.
- Split top status information from bottom contextual help and removed the obsolete Help toggle.

### Fixed

- Menus now fall back to the lower-right page button when their configured initial action is absent from Focused Actions.
- Any normal action can be removed without causing menu initialization crashes.
- Reset All Shortcuts now restores the Focused Actions manager defaults as well as Search Manager defaults.
- The Focused Actions shortcut is ignored during customization, preventing a crash caused by re-entering the manager.

## [Beta 99s] - 2026-01-25
### Added
- **Radial Selection**: Hold `ZL` and use the stick to quickly select buttons in the right panel.
- **Dynamic Module Support**: Enhanced support for Unity/Unreal Engine games with automatic `R1` register setup for module offsets.
- **Pointer Search Improvements**: Integrated `JumpBackMatch` concepts for higher quality and faster pointer search results.
- **Assemble GUI Enhancements**:
  - Tandem scrolling for code and data views.
  - Visual error highlighting for assembly lines with errors.
  - Click on error log to scroll to the corresponding error line.
- **New Documentation**:
  - [Dynamic Modules Guide](docs/dynamic_module.md)
  - [Pointer Search Method Primer](docs/pointer search.md)
  - [x30 Match Examples](docs/x30 match example.md)
- **Updated Manual**: Comprehensive updates to `README.md` and `Breeze.md`.

### Fixed
- Various bug fixes and stability improvements in the ASM Composer.
- Improved master code generation for dynamic modules.

## [Beta 99m] - 2025-08-27
- Readme update to 99m level.
- Initial preparation for major documentation overhaul.
