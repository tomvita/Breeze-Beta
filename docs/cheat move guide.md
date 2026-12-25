# Moving cheats after a game update

A game update changes the game's build id (BID), and a cheat file is made for one build. Cheats that write to fixed addresses, ASM hooks and code caves usually stop working, because the update moved the code and data they point at.

Breeze can move (port) the cheats of the earlier build to the new one. It compares the two builds' code and finds where each address went, then writes a cheat file for the new build. This guide walks through one move, start to finish, on Toy Story 3 (1.0.1 -> 1.0.3, build 3A63DC1CE2605EC8 -> B2F8DCB546DE62ED). Every screenshot is from the console, on Breeze beta128.08. The move took 4 seconds; on a large Unity game it takes about half a minute.

**What you need**

- Breeze beta128.08 or later.
- Something to move from. Either:
  - **what Breeze saved while the old version ran** (see [Before you update](#before-you-update) below). This is the usual case, or
  - **an update kit** of the old version (`kit_<BID>.bin.gz`), made by someone who had that version. Get Latest Cheat downloads one from MyNXCheats when there is one, and you can copy one into the game folder yourself (see [Without the old version](#without-the-old-version-update-kits)). Most games have no kit on MyNXCheats.
- No cheat file for the new build yet. Breeze offers the move only when the new build has no cheats.

---

## Before you update

Once the update is installed, the old version is gone from the console and Breeze can no longer read it. Everything the move needs about the old version has to be saved **while the old version is still installed**. Breeze does this by itself, but only when the game has cheats in Breeze's game folder, and only if you give it time to finish.

1. **Turn off automatic updates for the game** (or for the console) until this is done. An update installed in the background before Breeze has run the old version leaves nothing to move from.
2. **Put the cheats in Breeze's game folder.** Breeze saves a build only when it has a cheat file there (`sdmc:/switch/breeze/cheats/<game>/<BID>.txt`, or a cheat source file). Cheats from Get Latest Cheat are saved there already. Cheats that only live in `atmosphere/contents/<TID>/cheats/` are not: open the Cheats screen and press **Write Cheat to file** (right stick down).
3. **Start the game with the cheats, and open Breeze.** When Breeze attaches to the game it starts saving a copy of the build's code in the background (`codedump/main_<BID>.bin.gz`). On Toy Story 3 this takes about 3 seconds; on a large game it can take a minute. If you load cheats while it runs, the Cheats screen says *"Saving this build's code for after a game update (...). The cheats load when it is done."*
4. **Wait until both are done before you close Breeze or the game.** Open **Main > Game Information** (Y) and press Up to go to the last two lines. They change as Breeze works:

   | Line | While Breeze works | When it is done |
   | --- | --- | --- |
   | code dump | `dumping Game-TS3.consumer.nss 60% (13 of 21 MB)` | `code dump: Game-TS3.consumer.nss 21 MB -> 8 MB in 2.8 s (...)` |
   | update kit | `update kit: waiting for the code dump`, then `update kit: writing kit_<BID>.bin.gz` | `update kit: kit_<BID>.bin.gz written` |

   **On a Unity game there is a third step**: the game's function map (the old version's method names, which the move needs to find code the update rewrote and to tell a function from its identical copies). Without it, a move of Harvest Moon Echoes of Teradea's cheats left 22 of 81 behind and marked 20 more "to check". How you get it depends on the SwitchU **Home toggle** (Settings):

   - **Overlay:** Breeze builds it by itself, but only while it is behind the game, so press HOME to go back to the game and keep playing. It does not start while Breeze is on screen. The kit line says `update kit: the function map is built when you go back to the game`, then `update kit: building the function map first (... of ... classes)`. On Teradea it took about 4 minutes.
   - **No restart, Fast restart, Off, or no SwitchU:** Breeze can't build it behind the game in these modes, and the kit line says `update kit: needs the function map: Unity > IL2CPP map > Build (X)`. Build it yourself: **Main > Unity > IL2CPP map** (X), then **Build** (X), and wait on that screen until it is done. You don't need to go back to the game.

   Either way, when the map is done the kit is written again with the method names. If you close Breeze or the game before that, the map is started again the next time. The map is kept, so it is built only once per version.

   On Toy Story 3 the copy took 3 seconds and the kit 5 more. Closing Breeze or the game while the copy is being made throws it away, and it starts again the next time.

5. **On Unity and Unreal games, open Breeze while you are in play** (a save loaded), not on the title screen: when Breeze starts it records the names of the fields your pointer cheats go through, and on the title screen many of those pointers are still empty.

![Game Information's last two lines: the code copy is made and the update kit written](./images/cheatmove_00_code_saved.jpg)

On a later start of the same version the lines say `code dump: this build is kept` and `update kit: kit_<BID>.bin.gz is up to date`: everything is saved, and you can update.

If the line says `code dump: no cheats for this build`, Breeze did not find a cheat file for this version in its game folder (step 2). Breeze keeps the copies of the last 2 versions of each game.

If the old version's cheats are loaded when the copy is made, the code dump line starts with `N words under loaded cheats` (as in the screenshot) and is drawn small: the copy holds a few of the cheats' own changes, and the move treats those words as unknown. It still works. If the kit line says `update kit: not written (...)`, the reason is in the brackets.

Share `kit_<BID>.bin.gz` with the cheat file (for example on MyNXCheats): with it, a player who never had the old version can move the cheats too.

---

## 1. Open the Cheats screen

Update the game, start it, and open Breeze's **Cheats** screen. With no cheats for this build and an earlier build that can be moved, the line under the title says so:

**ZL+ZR+X: move 11 cheats from 3A63DC1CE2605EC8**

![The Cheats screen with no cheats for this build and the move offered](./images/cheatmove_01_offer.jpg)

Breeze does not load or download cheats by itself here, so nothing gets in the way of the move.

## 2. Move them (ZL+ZR+X)

Press **ZL+ZR+X** (the action is **Move cheats from earlier build**). A box shows each stage as it runs.

![The progress box: Moving 11 cheats from build 3A63DC1CE2605EC8](./images/cheatmove_02_moving.jpg)

Get the game to where you play before you move: some things a Unity game's cheats point at only exist once a save is loaded, and on its title screen those cheats come out "not moved".

It does not matter if Breeze was opened while the game was still loading. From beta128.09 the move reads the game's memory again when it starts. Before that, opening Breeze early could leave every cheat not moved (Minecraft Dungeons II: 0 moved, 0 to check, 9 not moved; now 3, 5 and 1).

## 3. Read the result

When it is done the box says how many cheats were moved:

**7 moved, 3 to check, 0 not moved (4242 ms) -> B2F8DCB546DE62ED.txt**

![The result box](./images/cheatmove_03_result.jpg)

| Word | Meaning |
| --- | --- |
| moved | Every address in the cheat was found in the new build with no doubt. |
| to check | Moved, but at least one address was found in a way that can be wrong. The cheat is in the file; try it first and watch what it does. |
| not moved | An address could not be found. The cheat is left out of the new file, so nothing writes to the old addresses. It stays in the old build's file, and `cheat_update.txt` says why. See [A cheat that did not move](#a-cheat-that-did-not-move). |

Press **OK**.

## 4. Try the cheats

The moved cheats are written as `<new BID>.txt` in the game folder and loaded.

![The moved cheats loaded on the Cheats screen](./images/cheatmove_04_loaded.jpg)

Try the ones to check first. If one does something wrong, turn it off; when an ASM cheat comes with an "off" cheat (like "Infinite health off" here), turn that one on to put the game's code back.

---

## cheat_update.txt: how each cheat moved

The move writes `cheat_update.txt` in the game folder. It starts with the counts and the time of each stage, then has one block per cheat. A line starting with `?` is the reason a cheat is to check. From this move:

```
[Infinite double jump] moved
    cave 0xD27900 (0x38 bytes) -> 0xD27BC0 in Game-TS3.consumer.nss
      cave +0x10: ADRP 0x12B8607 -> 0x12B8E26 (string "DoubleJump", the only one in read-only data)
    store 0x89ED8 -> 0x89ED8 (loose code match, 8 words; branch to 0xD27BC0)
[  Moon jump (hold ZL+B)] MOVED, CHECK
  ? main+0x17DCC88: no code loads it by its address, so it was moved as the statics around it were
    load main+0x17DCC88 -> 0x17DDF88 (static no code loads by its address; the 6 statics nearest it that the code loads (...) all moved +0x1300)
[Coins 9999] MOVED, CHECK
  ? offset +0x8 from a pointer Breeze can't name
    load main+0x17DFDB8 -> 0x17E10B8 (static, from 48 places in the code that load it)
```

How to read it:

- `store A -> B`: a code patch or hook at A in the old build is at B in the new one. "code match, 8 words" means the 8 instructions around it were found unchanged.
- `cave A -> B`: a code cave was moved, and every branch and address inside it was rewritten (`cave +0x10: ...`).
- `load main+A -> B`: a pointer cheat's start (a static) moved. "from 48 places in the code that load it" means every piece of code that used it agreed on the new address.
- `offset +0x8 from a pointer Breeze can't name`: the offset after the pointer is kept as it was. It is right unless the update changed the layout of that object; on Unity and Unreal games Breeze knows the field names and checks them, on other games it can't, so it says so.

- A line starting with `!` is why a cheat was not moved.

Each block names its reason in words, so read the block of any cheat that does not work.

The report ends with `[audit]`: addresses of the old build that are still written in other files of the game folder, such as scripts and comments in the cheat source file. The move does not change those files. Most lines are harmless comments, but a script listed there still has the old addresses (see [Make cheat recipes](#make-cheat-recipes)).

---

## A cheat that did not move

The result box counts it and the new cheat file leaves it out. To get it back:

1. **Read its block in `cheat_update.txt`**, the lines starting with `!`.
2. **Place it with Assist move** (Cheats menu, beta128.11). The move keeps what it knew of each address it could not place in `cheat_update_assist.txt`, and the screen lists those addresses, one row each:
   - **X on a code address** shows the game's function of the same name in the new version. `=` marks the old instruction, `~` the same one with other registers, and the cursor starts on the likely line. Press X on the right line.
   - **X on a class's variable** (a Unity pointer cheat's root) shows the words of main that hold that class now, nearest the old address first.
   - **Y** types the address yourself (`M+...` or hex), for anything else.
   - One pick fills every cheat that waited on the same address.
   - **+** puts every cheat that has all its addresses back into the cheat file where it was. A word that was the game's own becomes the new version's, and a patch whose instruction now takes other registers gets the new registers: check that cheat in the game. The cheat source file's `// name = ?` lines are filled in, and `cheat_update.txt` gets an `[assist]` line per cheat.

   A cheat whose code cave could not be placed is listed with the reason, but Assist move can't place it.
3. **Or make it again on the new version** with the tool that made it.
4. **Or fix a copy by hand:** take the cheat from `<old BID>.txt`, change the addresses and add it to the new file.

**Keep a copy of a cheat you fixed by hand.** If you remove `<new BID>.txt` and move again, the move leaves that cheat out again.

**Cheats made by Attributes (GAS) > Make cheat (scan) on Unreal games do not move.** They start from a slot no code loads and add a number that is really a class's vtable address, and the move can't follow either one. On Minecraft Dungeons II 1.1.1.0 -> 1.1.3.0 this was the one cheat not moved. The fixed index version, Make cheat (ZL+Plus), did move there, as long as the game keeps its attribute sets in the same order.

---

## Make cheat recipes

A `make_cheat.ini` (see [Make Cheat Recipes](make%20cheat%20recipes.md)) can hold addresses of one version too. A cheat made from an old recipe writes over the game's own data, and that crashed Harvest Moon Echoes of Teradea. So the recipe moves with the cheats, and Make cheat checks it before it opens (from beta128.09):

- **The recipe has to name its version** in a comment, `; build <BID>`, when it holds addresses. A file naming another version, or none, is refused with a box that says why. A recipe that takes every address as a `{name}` from the cheat source file needs no line.
- **After a move** the recipe has the new addresses and the new `build` line, and the old one is kept as `codedump/make_cheat_<old BID>.ini`.
- **If an address could not be moved**, your recipe stays as it was, and the part-moved result is saved as `make_cheat_updated.ini`, still naming the old version, so Make cheat keeps refusing it. `cheat_update.txt` lists the address under `[make_cheat.ini]`. Fix it by hand, then change the `build` line and replace `make_cheat.ini` with it.
- **A `requires_script` line is commented out by the move**, because the move does not rewrite scripts and that script still holds the old addresses. The hook comes from the moved cheat file instead. If that cheat is not loaded, Make cheat says so; load your cheats. To use the script again, change its addresses and take the comment off.
- **A `{name}` with no value in this version** stops Make cheat and Execute cheat before anything is added.

---

## Without the old version: update kits

A console that never ran the old version has no saved copy of its code. An **update kit** carries what a move needs instead: the old build's cheat file, and for each address a cheat uses, the instructions around it in a form that can be compared but holds none of the game's code.

- **Breeze writes the kit** of every build it saves code for, as `kit_<BID>.bin.gz` in the game folder. Share it with the cheat file.
- **Get Latest Cheat** looks in the game's folder of MyNXCheats. When there is no cheat file for your build but there is a kit of an earlier one, it downloads the kit and installs it: "Update kit installed: ZL+ZR+X moves its cheats to this build". Then do steps 1-4 above.
- **By hand:** copy `kit_<old BID>.bin.gz` into the game folder (`sdmc:/switch/breeze/cheats/<game>/`) with FTP or an SD card reader, then open the Cheats screen. The kit is installed and the move offered as in step 1.

A move from a kit gives the same cheats as a move from the saved code.

---

## Good to know

- **The move is offered only when the new build has no cheat file.** If Get Latest Cheat already downloaded one (from a cheat site), that file is used and nothing is moved. To move anyway, rename or delete `<new BID>.txt` in the game folder and open the Cheats screen again.
- **"Nothing to move"** says why: "this build has a cheat file already", "no earlier build of this game has its code saved and a cheat file", or "the cheat file of build ... has no cheats".
- **Your cheat source file** (`<TitleID>.ini`, see [Cheat Source](cheat%20source.md)) gets a `[build <new BID>]` section with the moved addresses, so its names follow the update too.
- **Unreal games: the tools rescan by themselves after an update.** `ue_profile.ini` was written for one version. From beta128.09 a profile whose name pool no longer reads as names is ignored, and the next Unreal tool scans again, with no need to delete it.
- **The old cheat file is not changed.** If you go back to the old version, its cheats are still there.
- **Make cheats with Breeze's own tools when you can.** A pointer cheat made with Make cheat, a field view or the Unity menu records the names of the fields it goes through, and after an update those names find the fields again even when the game moved them.
