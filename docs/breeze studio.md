# Breeze Studio Guide

Breeze Studio is Breeze on your PC: one window, with a tab for each kind of work, talking over Wi-Fi to Breeze on the Switch. It is for the times you sit at a PC with the Switch beside you. Breeze's own screen is one of the tabs, so nothing is lost; the other tabs do the same jobs with a mouse, a keyboard and a large window: searching memory, managing cheats, reading the game's objects, finding the code that touches a value.

![Breeze Studio showing Breeze's screen in its first tab](./images/studio_01_screen.jpg)

It is released on its own, from Studio 0.05, at [tomvita/Breeze-Studio](https://github.com/tomvita/Breeze-Studio/releases): `pc_app.zip` has Studio and the [PC app](pc%20connect%20app.md), which is now Studio's first tab, and `pchost_<version>.zip` is for games on the PC. Each Breeze release note names the Studio release to use with it; before 0.05 Studio came with Breeze (beta129.00 to beta129.04).

## What you need

- Breeze **beta129.00** or later on the Switch, with PC connect on (Settings > **PC connect**; the screen shows the Switch's address and the code).
- The Switch and the PC on the same network.
- **Python 3** on the PC, with Tk (the Windows installer from python.org includes it; on Linux install `python3-tk`).
- The **Pillow** and **capstone** packages. The first time Studio starts without them it lists them and installs them if you say Yes (or run `py -m pip install pillow capstone` yourself). For **Hook here** in the Code tab also **keystone-engine** (`py -m pip install keystone-engine`).
- Everything from `pc_app.zip` in one folder, keeping the `studio` folder beside `breeze_studio.py`.

## Start

Double-click `breeze_studio.bat`, or run:

```
python breeze_studio.py
python breeze_studio.py 192.168.1.65 0303
```

Start what Studio talks to, then type its address and code at the top and press **Connect**. Both are remembered, with the ones you used before in the address list. The Start tab says the same:

| You use Studio with | First | Address | Code |
|---|---|---|---|
| a Switch | open Breeze, turn on Settings > **PC connect** (same network as the PC) | the IP Breeze shows | the code Breeze shows |
| the Lichii fork | Configure > Debug > **Enable PC connect**, start a game | `127.0.0.1` | the code shown there |
| another yuzu-family emulator | turn on **Enable GDB stub** in its Debug settings, start the game, then `emuhost.exe` ([Emulators](#emulators)) | `127.0.0.1` | `1234` |
| a game on this PC | start the game, then `pchost.exe` ([PC games](#pc-games-pchost)) | `127.0.0.1` | `1234` |

When Connect fails, the header says why and the Start tab says what to check:

- **nothing answers at ...**: nothing is listening at that address yet. Turn on PC connect in Breeze, start emuhost or pchost, or type `ip:port` if the program uses another port.
- **no answer from ...**: the IP is wrong (it can change after the router or the Switch restarts), the Switch is asleep or Breeze is closed, or the PC and the Switch are on different networks (a guest network, a VPN or a firewall).
- **wrong code**: the code is wrong; the message says where the right one is shown.

**System... (a Switch, when Connect fails):** the button appears next to Connect and reaches the console through the sys-ftp sysmodule, so it works while Breeze is not running. **HOME** presses the HOME button, which brings Breeze up when Breeze is set up as the HOME menu; then press Connect again. **Memory** shows how full each memory pool is: if HOME does not bring Breeze up and the applet pool has almost nothing free, only a reboot helps. There are also **Running title**, **Account**, **Terminate...**, **Reboot** and **Shut down**. It needs sys-ftp running and the Switch awake; the FTP port is 5001 until you change it in the window. While connected, the same window is under **System...** on the Screen tab.

**A Studio is open already:** starting a second one says so first and lists the open windows with the host and game each is on. **Switch to it** brings the picked one to the front (double-click does the same); **Close it and open here** closes it as its X would (it may ask about its breaks and watches; answer there) and then opens the new one; **Open another** keeps both, for a Switch and a PC game at once; **Cancel** does nothing. To use the open Studio on another game, type the address in its header and press Connect. `python breeze_studio.py --new` opens another without asking (Windows only; elsewhere it never asks).

## The header

- **Address**, **Code**, **Connect**: which Switch. An address may be `ip:port` when the other side is not on port 6801.
- **The Breeze button**: says whether Breeze is in front of the game and switches it. This matters more than it looks: **while Breeze is shown, the game is stopped.** Nothing in the game's memory changes, so a search for "changed" finds nothing and a watch records nothing. Press the button to hide Breeze, do the thing in the game, then come back.
- To its right: Breeze's version, the game, its title id and build id. The window's title says the same, with Studio's own version first.
- **Fit**, at the right end: the window as small as it can be with everything in the tab shown. Every table's columns become as wide as their widest text and the table as tall as its rows, every list as wide as its longest line, and the bar between side-by-side parts moves to where the left part ends. When the rows are more than the screen holds, the window takes the screen's height and the tallest list gives up rows first. A table that fills later (a new search, another object) is not refitted: press Fit again. A tab in a window of its own has its own **Fit** (and **Dock**) at its top.
- **A new window grows to what it shows.** A window Beside opens, or a tab detached for the first time, is fitted at once and then, for 20 seconds, grows (never shrinks) as its rows come in: Memory's names, a long object list. Move or resize it and it is left as you made it.
- **On top**: Studio's window and its detached tabs stay above other programs, so a PC game in front does not cover them. It is remembered.
- **Set in the game** (the strip under the header, once connected): the breaks and watches the game has now, read every 3 seconds: data watch, code watch, each break, and in red a game thread held or the game stopped at a break. Grey when nothing is set, amber when something is. Click it for the list: **Remove picked**, **Remove all**. They live in the game, not in Studio, and stay when Studio closes, so closing asks: Yes removes them, No keeps them (a watch left collecting), Cancel stays open. A break forgotten under a hook once became part of the hook. The window's lower list keeps every break and watch Studio set in this game build, newest first: **Turn on again** (or double-click) sets it again, **Forget** drops it. A code address is kept as M+offset and holds after a game restart; a watch on a heap object belongs to that run, and a later run follows the pointer chain it was set by (set from Memory, Objects or Bookmarks with a chain) or refuses rather than watch whatever is at the old address now. Breeze's own watches set on the Switch are not in it.
- **Build saved** (the right end of the same strip): Studio keeps a copy on this PC of every game build that has cheats, because moving the cheats after a game update needs the old build, and it can't be read any more once the game is updated. It is made by itself a few seconds after Connect, and again after Save to SD: main's code, where every function starts, the function and field maps, and the cheats, in `.breeze_studio\builds\<title id>_<build id>\` in your user folder (39 MB for one Unity game). On an emulator or a PC game Studio reads the code itself and has the Unity maps made; on a Switch it copies what Breeze has made there (its code copy and maps) and starts nothing: from beta129.13 press **Game Information > Prepare update kit** in Breeze first. Amber: something is missing, and the line says what (a map that is still another build's is refused). Click it to save now (also for a game without cheats), open the folder, or turn the saving off. `builds_folder` in `.breeze_pc.json` puts the folder elsewhere.
- **Essentials file** (prototype; the same menu): `<title id>.essentials.json`, beside the saved builds, holds the cheats of each build and only what is needed to find their places again: names, hashes of the few functions they touch, the classes and fields of the pointer chains. It is kilobytes instead of megabytes and holds no game code beyond the single words the cheats replace. **Share these cheats' essentials** makes it and saves a copy to give away, and lists the cheats it can't anchor. **Move cheats here from an essentials file** searches the running build (saved first) for a file's cheats and shows each as moved, CHECK or NOT MOVED, to copy or save; nothing goes into the game by itself. Switch games only, Unity best; needs numpy (`pip install numpy`). By hand: `python studio/essentials.py`.
- **rows**, beside Fit: the most rows Fit gives any one table or list (30 at first), so one long list, such as Objects' classes or Memory's rows, does not take the whole height from the rest. It applies to the windows Beside opens too.
- **Beside** (on at first): when one tab sends you to another (Open in Memory, Field view, Jump to target, Open in Code...), that tab opens as a window of its own next to the window you were in, fitted to what it shows, instead of taking that tab's place. It goes to the right if the screen has room, else to the left. The next action of the same kind reuses that window, without moving it. Clicking a tab still switches tabs as before. Turn Beside off for the old behaviour; on a Switch each window keeps a connection of its own.
- **Dialogs** (Make cheat, the AOB / hook / patch makers, Functions, Find pointer chains, Detection...) open in the middle of the screen Studio is on, not at its top left. One that places itself (the value dialog, by the row it is for) keeps its place.
- **Switching from the keyboard**, in any Studio window: **Ctrl+Tab** / **Ctrl+Shift+Tab** go to the next / previous tab in the tab order, bringing its window to the front when it is detached; **Ctrl+1** to **Ctrl+9** go to the 1st to 9th tab and **Ctrl+0** to the 10th; **Ctrl+Space** opens a list of every tab (each marked tab or window): type a few letters, Up / Down, Enter goes there, Escape closes it. With nothing typed, Enter goes to the next one, like Ctrl+Tab.
- **Mouse back and forward buttons**: over Memory, Objects or Code, they step back to the view before and forward again, the same as Back in those tabs. Opening something new drops the views you went back from.

A tab connects the first time you open it. Breeze takes six connections at a time; on a Switch the tabs other than Screen let go of theirs when you open another, so you never run out.

### Changing a value

Changing a value in Memory, Workbench, Objects or Bookmarks, or a cheat line's value in Cheats, opens one pop-up: the value now in four boxes, **Decimal** (signed), **Hex**, **Float 32** and **Float 64**. Type in any of them and the others follow, so you see at once what 1.5 is in hex, or what a hex word is as a float. **OK** writes the bytes the boxes show, as wide as the value. On an 8-byte value Float 32 is the low 4 bytes (typing there keeps the high 4); on a 4-byte value Float 64 is off, and on 1 or 2 bytes both floats are. A Bookmarks field with names (`enum`) still takes a name typed in.

## Screen

Breeze's own screen, driven from the PC: this is the [PC app](pc%20connect%20app.md), with everything it has (keyboard and mouse, game input, screenshots, save snapshots, the text view, the cheat source editor). Use it for anything the other tabs do not cover.

## Engine

What the game is built with: Breeze's engine scan as a report. The engine and its version, middleware, the Nintendo SDK, the modules, which Breeze tools fit the game, then every pattern Breeze looked for with its count and first hit. **Scan again** has Breeze redo it; **Copy all** puts the report on the clipboard.

## Search

Breeze's memory search, with any number of searches side by side. Each search is a **target** with a name (the hero's HP, gold, a timer); a target is a candidate file on the SD card, so nothing large crosses the network.

![The Search tab](./images/studio_02_search.jpg)

- **New target**: a name, a type, a mode and the value. Every mode of Breeze's search is there, by the names Breeze's Search screen uses (`[A..B]`, `<A..B>`, `[A,B]`, `SAME` ...), and `unknown` for a value you do not know yet (a dump of memory to compare later).
- **`==*A` and `==**A` look for A as u32, f32 and f64 in one search**, so you need not know how the game stores the number; `==**A` also takes a float up to 1 away (the game shows 80, memory holds 79.6). The type box says `any` for them, the target's row `u32/f32/f64`, and the candidates' **type** column says which each one is: values are shown in it, and Set, Inc, Revert, Hold, Bookmark and the batch buttons write in it. u8 and u16 are left out, because small types bring far too many hits: when nothing is found, search again with `==A` as `u16`, then `u8`.
- **Queue** several targets and **Start queued**: one pass over memory finds them all.
- Each target's row has its own next step (`++`, `--`, `DIFF`, `SAME`, a value...) and starts with the condition that made its file: for the usual second search, type the new value and press **Enter** (or **Step**). The box is then empty for the next one. **Step all** steps every row with its value typed (or a mode without a value picked) in one pass.
- The **type** box on a row reads the file as another type from the next step on (a u32 search that turns out to be a float).
- **Every step is kept.** The **Steps** list beside the candidates shows each step of the target: its condition, how many it left, when it was made, and a **picture of the game** at that moment (click it to see it bigger). Pick a step to see its candidates; **Undo** goes back one step at a time.
- **Split...** makes a new target of some of a step's candidates and leaves the step as it is. All players had 100 HP, now some have 50 and some 45: pick the step, split off `==A 50`, then `==A 45`, and there are two targets to go on with. Any mode works, and `++`, `--` and `SAME` compare with the values of the step picked.
- **Split by type** turns a step made by `==*A` or `==**A` into a target for each type found (`hp_u32`, `hp_f32`, `hp_f64`). It goes by the values of that step, so it works after the game has moved on too. Do it before `++`, `--` or `SAME`, which read one type.
- **Use as B** puts the picked step in the row's value box for `SAMEB`, `DIFFB`, `B++`, `B--` or `NotAB`: `hp:1` is step 1 of `hp`, and you can type it yourself, for another target too. The bar is full again as in step 1: `SAMEB hp:1`. The step in use as B has a **B** and a yellow row in the Steps list, and its target's name says `[B: 1]`, until the step is made.
- **Roughly** is for a bar with no number: "it is about halved". Type the percent, `50` (it takes 40 to 60) or a range, `45-55`, and only values that are now that much of their last value stay. `--` alone also keeps 100 -> 1 and 100 -> 99. Whole numbers may be rounded either way (half of 3 is 1 or 2); a value that was 0 or less has no percentage and is dropped. It reads one type, so after `==*A` split by type first. The host has to know it too: the Breeze, emuhost, pchost or Lichii of the same release or newer.
- **RoughlyB** (from Studio 0.34) reads the bar at three moments: at a B step, at the last step and now. Its percent is how far the bar went on after the last step, of what it moved before: full, then 60, then 30 is 40 points and 30 more, so `75`. An empty bar need not be 0 and a fuller bar need not be a larger number: only the changes are compared, so it finds a value that counts down, starts at 5000 or is negative just as well. A bar that turned back has a percent below 0: 100, 20, 60 is `-50`. The easy way is **Compare with now...** (next item). By hand: choose RoughlyB, put the B step in the row's first box (`hp:1`, or **Use as B**) and a percent or a range in the second: `75` (65 to 85), `70-80` or `-60..-40`. Or type what the bar showed in the line below, `100`, `60` and `30`, and its button copies the range that gives; **points either way** is how much wider than the percent itself the range is, on each side; left empty, Studio works it out. The bar must be at clearly different levels at B and at the last step, and a value that was the same at both is dropped. For something that goes round, such as an XP bar, all three have to be in the same round. Small whole numbers (3, 2, 1) match easily; make another step at another level. Breeze's own Search screen still has the earlier RoughlyB: A to B percent of the B file's value.
- **Compare with now, measure a bar or a pie...** (under the picture; `measure a bar...` before Studio 0.32) shows the step's picture beside the game as it is now. **Take again** (F5) takes a new one, either side can show another step, the wheel zooms and the right button moves both pictures, and **only what changed** darkens the rest. To measure a bar, drag a box over the whole bar, its empty part too, on either picture. Both bars are then shown big, with how full each is: blue lines are the bar's ends, yellow is where the filled part ends; drag a line that is off. "Now is 53 % of step 2" suggests a range, `48-58`, in the **search** box: leave it or type a tighter one, and **Use in Roughly** puts it in the target's row; then press **Step** before the bar moves. **With an earlier step on the left there are three pictures** (from Studio 0.34): that step, the last step and now, with three big bars (or three pies) below. The range is then RoughlyB's, and **Use in RoughlyB** puts it in the row with that step as B. When the row already has RoughlyB and a B step, the window opens that way. The box is remembered for each target. An XP bar starts again at a level-up: compare within one level.
- **A pie** (from Studio 0.32): a round or square icon that fills like the hand of a clock goes, such as a skill's cooldown. In the same window pick **pie** and drag a box that just fits the icon. Below, the pie is unrolled into a strip, and on the pictures a blue hand shows where it starts and a yellow one how far it is filled. It starts at 12 o'clock and goes clockwise; drag the blue line when it starts elsewhere, and tick **it fills against the clock** for the other way round. The same tick measures what is left when the bright part is what is gone. Studio compares the two pictures angle by angle, so the drawing on the icon does not matter. When it cannot tell (both the same, or one full and the other empty) the strip says `?`: drag its yellow line. For a pie that is a thin ring, drag the yellow lines too.
- Each candidate kept takes 16 bytes on the SD card (a million: 16 MB); the list's title shows the total from 1 MB. Right-click a step to delete its file. The dump of an `unknown` search is not kept: only the first Undo after it goes back to it. Pictures are on this PC, in `.breeze_studio\search` in your user folder; a check box turns them off. On a PC there is none when the game is minimized or its host runs on another computer.
- The candidates of the selected target are below, with live values: **Set**, **Inc**, **Revert**, **Hold** / **Unhold**, **Bookmark**, and **Export** to a CSV file.
- The **label** column names the field a candidate sits on: `TextTween+20 target` is field `target` at +0x20 of a `TextTween`. It is the field Objects' **Field view** would pick (Unity: the IL2CPP map, or the class in memory; Unreal: the profile), or a label you gave the field (`sPlayer+20 coins`, see [Names for a game Studio does not know](#names-for-a-game-studio-does-not-know)), which wins. An array element reads `Entry<int, int>[]+2C [0].value` (element 0 of a dictionary's entries, its value). On a GameMaker game it is the variable: `global.gold`, `obj_hero_mage.the_mana`, `global.essence[2]` (each page of labels builds the host's pointer index once, under a second on Lichii, and drops it after). Empty: no known object holds the address. Labels come in a moment after the rows, on a connection of their own.

- **Right-click a candidate** to take it further: **Watch this address** starts "Who touches an address" on it in the Watch tab, **Add to bookmarks**, **Open in Memory**, **Field view** (the object that holds it, in the Objects tab), Hold, Unhold and Copy address.

![A watch started from a candidate](./images/studio_watch_from_search.jpg)

Hide Breeze before a step that depends on the game having moved on.

These searches are Studio's own: they are kept in `switch/breeze/search/<title id>/` and do not show on Breeze's Search screen.

**Old search files are deleted by themselves** (from Studio 0.32). A candidate file holds addresses of one run of the game and is of no use after a restart. When the Search tab connects, or sees that the game was started again, it deletes the files of the earlier run, with their steps and pictures, and the status line says how many and how large they were. Folders of other games are cleared too: on a Switch at once, on this PC when that game has ended (files without a note, from an older Studio, after a day). Files of other games on another PC are left alone, and so is anything in those folders that is not a search file. A bar's or pie's box is kept, because it is at the same place next time. One restart is not noticed: a game started again inside a stock emulator that kept running, when it lands at the same address. Delete such targets with the ✕ on their row, or restart the emulator.

## Cheats

The cheat list as on Breeze's Cheats screen, with an editor beside it.

![The Cheats tab](./images/studio_03_cheats.jpg)

- Double-click or Space turns a cheat on or off. **Turn off all** and **Restore** as on Breeze.
- Select a cheat to see its code, one opcode per line. Change the name or the code and **Apply edit**; **Add as new**, **Duplicate**, **Delete**, **New folder**.
- **Cut (-)** and **Paste (+)** move cheats as Breeze's Cut Cheat and Paste/Duplicate Cheat do, through a stack: Cut (or the **-** key on the list) takes the picked cheats off the list and pushes them onto it, a folder whole with everything in it. Paste (or **+**) pops the newest entry and puts it in front of the picked row, inside that row's folder (at the end of the list when no row is picked); pasted cheats come in off. With the stack empty, Paste duplicates the picked cheat in front of itself. The label beside the buttons shows how many entries the stack holds and the top one; **Clear stack** empties it. Cutting an ASM or code-patch cheat that is on puts the game's instruction back, as Off does. A cheat's place in the list is its number, so Paste numbers the cheats after the insert point again (the ones that were on stay on, pchost toggle keys go with them).
- **Double-click the value** of a code line (or right-click the line > **Edit value of this line...**) to change it in the value pop-up (see [Changing a value](#changing-a-value)). The opcode decides which words are the value and how wide it is, as the cheat VM reads them: in `400E0000 00000000 00002710` the last two words are an 8-byte value (10000); in `04000000 00123456 0000270F` the last word is a 4-byte one; `6T..`, `7T..`, `9T..` with a value, `C0T..4..` and a loop's count work the same way. Typing 1.5 in Float 32 on `400E...` gives `400E0000 00000000 3FC00000`. The line is rewritten; **Apply edit** keeps it.
- Right-click a store line (`A8EF0200 00000000`: [R15 + 0] = R14) > **Change to read**: it becomes a load of the same place into the same register (`580E2F00 00000000`: R14 = [R15 + 0]), and the constant load of that register before it (`400E0000 ...`) goes. The cheat then reads the field instead of writing it, leaving its value in R14 for a store after it: for `the_health = the_max_health`, make a cheat on each, change the_max_health's to read, and put the_health's code after it without its `400E` line. Or let Studio join them: pick both in the list (ctrl-click) and press **Merge read + write** under it. It adds one new cheat, off, named `the_health = the_max_health`: the read's code (its off block dropped), then the write's without its constant load of that register (its off block kept). When both walk the same chain from main, the lines they share are walked once in R15 and the read branches off into R14 where they part (`580E2F00 00000AC0`: R14 = [R15 + AC0], then `580E1000 00000000`), so the_health = the_max_health is 7 lines instead of 9. The picked cheats stay. **Several reads** (pick the write and every read): their values are added and the sum is written, `the_health = the_max_health + the_max_health_add`. Studio asks whether to add them as floating point (float or double, math type 10, `98AEE0D0`: R14 = R14 +f R13; a GameMaker real, a Unity float) or as integers (`980EE0D0`). Each read after the first gets a register no picked cheat uses (R13, then down). The Slormancer's hero shows why: the_health tops out at the_max_health (566) + the_max_health_add (104) = 670. Float math is in Atmosphere's and Breeze's cheat VMs, Lichii, emuhost and pchost; a VM without it (Eden's) adds nothing. It refuses two writes, two reads, different widths, or a condition key on either (key the new one afterwards).
- **Off:** under the code says what turning the cheat off writes back (its off block, `C046E5E0` ... `20000000`, which never runs while the cheat is on): `Off: writes 1.5 f32 / ...` or `Off: none`. **Add off value...** adds one that writes where the cheat's last store writes, filled in with the value there now (the game's own while the cheat is off); **Change...** sets the value it writes in the value pop-up; **Remove** takes it out. On a cheat in the list they apply at once, as the key buttons do; on a new one they change the code box. An ASM hook or a code patch needs none: the game's code goes back on its own. In **What it does** the block's lines read `off block`, `off: ...` and `end of the off block`.
- **Condition key...** makes a cheat run only while a button is held (on a PC game's AOB code cheat, pchost 0.8b: its hook is in the game's code only while the buttons are held, the game's own bytes the rest of the time); **Add freeze game code** adds Breeze's two freeze cheats.
- **Save to SD** writes the cheat file and **Load from SD** reads it again; **Import .txt** / **Export .txt** read and write a cheat file on the PC. Export adds a "<name> - restore" cheat after each code-patch cheat, for people whose cheat tool cannot put the game's code back.
- **Changes not saved to SD** show in red above the status line, naming each cheat that is new, edited or deleted since the list was last loaded or saved, and the button reads **Save to SD \***. Starting the game again loads the SD's file, so these changes would be lost. Edits made outside the tab (another tab, a helper over PC connect) count too: the code is read every 6 seconds. Turning cheats on and off does not count.
- **Make cheat** makes a cheat from one of the game's recipes, as Breeze's Cheats > Make cheat does (`make_cheat.ini` in the game's folder, the format in [make cheat recipes.md](./make%20cheat%20recipes.md)). Pick rows of the recipe's table (items, for example), fill in the values it asks for and the key, and the cheat is added on, replacing one of the same name, and saved to SD. A recipe that holds addresses must name this build; the cheat it `requires` must be in the list already (it is turned on when it is off).
- The list shows each cheat's number (the one PC connect's `cheats on 7` takes) and its **kind**: ASM (a hook with a cave), patch (a code patch that keeps the game's instructions), code, pointer or value, with ", key" when a button gates it.
- **Off** and **Turn off all** put a code-patch cheat's original instructions back, in one step (Breeze does it on the second press of a green cheat).
- **Merge into...** moves the selected cheat's patches into another cheat, as Breeze's Merge into: one cheat that patches many places and keeps the game's instructions. Naming the cheat itself converts an older patch cheat (and its "- restore" cheat) into this kind.

**What it does.** Under the code box the cheat is written out in words: each opcode, the address it reads or writes in the game right now and what that address holds, and for a write into the game's code the instruction itself (`main+958D5C:  nop   (there now: str s0, [x19, #0x1c])`). An ASM cheat gets a line above saying so (`ASM hook at main+5B5BE50, branching to a cave at main+9ADFD40 (107 instructions ...)`), each 8-byte cave line shows its two instructions, and branch targets read `main+X`. Conditions are taken as true and a loop is gone through once, as in Breeze's Trace cheat. A key condition reads as the buttons it waits for, held or once a press (both the old `8` form and Breeze's `C4`). Pick a line, then **Jump to target** opens its address in Memory and **Jump to ASM** opens the patched code in Code; double-click does whichever the line has. With no line picked, Jump to target takes the cheat's last address (the value it writes). A pointer cheat's chain goes with it (`580F...` loads, `780F` / `9...` adds, `400E` values are followed), so Memory opens on the chain, e.g. `main+44298C0 › +B8 › +0 › +30 › +208 › +20`, and ◀ walks back along it. **Read again** follows an edit of the code box. On a Unity IL2CPP game with a field map the places are named too: each pointer it reads as the field it is (`ForgeUI.instance : ForgeUI`, `[0] : IWidgetFocusable -> UnitInfoPanelView`, the declared type and, when it differs, the object's real class), the value it writes by its field's type (`850` for an int, `100` for a float, a register's number as the type it is written as, a width that does not match the field noted), and a line on top says the whole cheat at once: `writes 850 (int) to ForgeUI.instance > focusables[0] > _unit > currentHp` with its chain.

## Bookmarks

Values by name, live. On a Switch the tab opens with a view named **Breeze**: the bookmarks of Breeze's own Bookmark screen for this game, read through Breeze.

![The Bookmarks tab showing Breeze's bookmarks](./images/studio_04_bookmarks.jpg)

- Double-click a value to change it; double-click its **address** to open it in Memory (with its chain). Right-click for **Hold** / **Unhold**, **Make cheat** (adds a cheat, off, that writes the value through the pointer chain; **When turned off, write:** puts the value now back when it is turned off), **Copy address**, and **Add to Breeze's bookmarks**.
- **Add bookmark...** adds one by pointer chain.
- **Open file...** loads a game file of your own: named roots, structures and tables of records, described in a small text file (the format is at the top of `studio/studio_bookmarks.py`).

A bookmark you add to Breeze's from the PC shows on Breeze's Bookmark screen too.

## Memory

The game's memory as Breeze's Memory Explorer shows it: a pointer chain, and the memory where it lands, one detected value per row. The values are live.

![The Memory tab](./images/studio_memory.jpg)

**The chain.** The line at the top reads like a Breeze bookmark: `main+4468F70 › +B8 › +0 › +10 › +18 › +2C` reads the pointer at main+4468F70, then the one at that + B8, and so on, and lands at the last one + 2C. The step the cursor is on is highlighted; after it, greyed, the steps you came back from. Beside it: the depth (`z=`), the cursor's address and its field.
- Picking a row moves the highlighted step's offset onto it, as Breeze's cursor does (the greyed steps stay).
- Double-click (or Enter, or Right) on a pointer to **follow** it: one more step. **◀** or Left goes one step back, the cursor on the pointer this step was read from; **▶** or Right goes forward again along the greyed steps. Click any step to go to it.
- **▲ Page** / **▼ Page** (Page Up / Page Down) move the cursor a page, as on Breeze, so it stays on screen.
- **Field view**: when the cursor is in an object Studio knows (Unity, Unreal), the page is that object, from its start to its end, each row a field with its name and type (an array: its elements, `[0].value`); the status line names it. Moving out of it (a page, a step elsewhere) shows plain memory again; **field view** off keeps plain memory.
- Each read resolves the chain again, so the view follows an object the game moves. A step that no longer points anywhere is shown red.
- "Open in Memory" from Bookmarks, from an Objects row (Find chain's rows too) and from a pointer scan's chain keeps the chain; from a Search candidate it starts at the address (or main+ inside main). Type a chain in **Address** too: `[[main+4468F70]+B8]+10`, or a pointer scan's `main+4468F70 B8 +10`. **Back** returns to where the view was before the last go-to; **Copy chain** copies the picked row's chain.

**Smart display.** Each row is one value whose type is detected, shown in the type column: `ptr` (the value says where it points: `main+`, a field, a named object), `f32`, `f64`, `s32`, `text`, `fixed` (32.32, Breeze's Fp), `hex32` when nothing matched. On Unity and Unreal the where column names the field (`Dictionary`2<int, int>+18 _entries`, read in the background by the Objects tab's reader) and the field's own type is used before any guess (an enum: as wide as the field). **smart** off shows plain hex words where no field is known; known fields keep their type.
- **Detection...**: the detectors in order, top first (the first that matches a value wins); each can be switched off, and has its limits (a float counts from 0.1 to 100000 by default, as on Breeze; a pointer from 0x10000; an integer up to 100000; text from 4 characters; `fixed` is off until you tick it). **Up** / **Down** set the order; **Apply and save** keeps them for every game.
- Right-click > **Show as**: one value's type by hand (`*` after the type marks it); **auto** gives it back to the detectors. It is kept per game relative to the object it is in, so it holds when the object moves.

**Right-click a row:** **Follow pointer**, **Edit value** (the decimal / hex / float pop-up, as wide as the value), **Show as**, **Hold** / **Unhold**, **Make cheat...** (the chain from main, then a store of the value you set, and what turning it off writes back: Copy, or add it to the game's cheats, off), **Add to bookmarks...** (Studio's Bookmarks tab, with the chain), **Add to Breeze's bookmarks...** (Breeze's own file, through Breeze), **Copy chain**, **Who points here** (a list of the places that hold this address), **Find pointer chains to here**, **Field view of what it points at**, and the address menu every tab shares (see [Workbench](#workbench)). Make cheat and Breeze's bookmarks need a chain from main (or a region): on a plain address, find a chain first.

**Tandems: records side by side.** Right-click a row > **Open in tandem** (or **Open what it points at in tandem**), or **Tandem...** on the top row (an address or a chain), adds a view beside the first; any tab's address menu has **Open in tandem** too, and so does the Code tab's instruction watch. Each one you open is added to those already there. Every view shows the same range of its own record (the object its chain's last pointer points at, or the address it was opened at), with the first view's rows and types, so each row has its pair beside it. A value that is not the same as the first view's is marked red in both, and each tandem's status line counts its own (`12 of 236 values differ`); **Next difference** goes to the next one. Pages, scrolling and the picked row move together. With **move together** on, following a pointer, ◀ and ▶, and **Back** (or the mouse's back and forward buttons) in one view do the same in the others, so you can walk several objects of a class step by step; a tandem with it off stays where it is. **Open in the first view** (right-click in a tandem) moves an address over.

- **insert next to original** (top row of the first view): on, a new tandem goes right after the view it was opened from (the first view, for one from **Tandem...**, **Closed tandems** or another tab); off, at the end. The choice is kept.
- **✕** on a tandem closes that one.
- **Closed tandems ▾** lists the ones you closed in this game (and those still open when Studio was closed), the last one first, 25 at most: pick one to add it again. A record at a plain address is greyed in a later run of the game, when something else is there; one with a chain from main opens again.
- With three tandems or more the hex column and the long labels go, to leave room for the values. Drag the bars between the views to share the width your way.

### Pointer chains to a value

A value you found moves when the game restarts. A cheat reaches it through a **pointer chain** from the game's main module: read a pointer there, add an offset, read the next pointer, and so on. Right-click the value's row > **Find pointer chains to here** and Studio lists the chains to it in the **Pointers** tab (emulator hosts and PC games). The tab keeps every scan per game: after Studio is restarted, open it and the last scan is there. On a PC game the chains also start at the game's own DLLs (`{mod:UnityPlayer.dll}+1C3A0 10 +20`), and on a Unity Mono game at every class's statics (`{Player}+0 F8 +98`); those places move every run, so Make cheat starts such a chain at its root's static register (`roots.txt`), which pchost fills in every run.

- Set **depth** (how many pointers deep), **max offset** (how far a field may be from the start of its object) and **chains** (how many to keep), then **Scan**. The defaults (4, 800, 5000) suit most games. The chains are sorted shortest first before the list is cut, so a small **chains** number drops the long ones first, and the chain the game keeps is often a long one.
- Each chain is written the way a cheat walks it: `main+7182B0 7A8 0 +20` reads the pointer at `main+7182B0`, then the pointer at that + 7A8, then the one at that + 0, and adds 20. Beside it: where it lands now and the value there.
- **Which chain is the right one** is not decided by length or by small offsets. Restart the game, find the value again, type its new address in the box and press **Keep only chains to here**: the chains that no longer land on it are dropped. After two or three restarts the chains left are the ones the game really uses. The list is kept per game on the PC, so it is still there after Studio is closed. **Find target by chains** saves searching for the value again: type its value (and type, u32 by default) and press it. Studio reads where every chain lands now and puts the place most of them reach that holds the value in the Address box; then press Keep. Empty value: the place most chains reach. **Remove broken** drops the chains that lead nowhere now (a pointer on the way reads no memory) without needing the value's new address. **Auto clear** does the clearing for you: its menu picks what goes (broken chains, chains whose end does not hold the value in the value box, chains that do not land on the Address box; **Clear now** does it once), and with the **auto clear** box ticked it runs every 3 seconds while you play. A clear that would drop every chain is refused and turns auto clear off (the value changed, not every chain). Chains dropped are gone from the saved scan, so untick it before the value changes on purpose; **Undo** puts back the list as it was before the last Keep, Remove broken, clear or Remove from the list (the last 20 changes since Studio started).
- **Make cheat**: pick one or more chains, choose the type and the value, and **Copy** the cheat or **Add to the game's cheats** (added off). **When turned off, write:** starts with the value at the first chain's end now, ticked when one chain is picked.
- Double-click a chain to open Memory where it lands.

Fast Fusion in Lichii: the scan read 39 GB of memory in 6.7 s. Of the first two chains chosen by hand, one broke at the next restart; **Keep only chains to here** finds that out for you.

This needs a host that answers `ptrscan`: a game in an emulator (the Lichii fork, or `emuhost`) or a PC game (`pchost`). Breeze on a Switch does not have it yet.

### Names for a game Studio does not know

For Unity, Unreal and C++ games with type information, Studio and Breeze know what each object is. Some games keep a name for every kind of object in memory in their own way. A small file in the game folder, `object_names.txt`, says how to read it:

```
v1
type +0
name [+8] +2 ::
back 800
```

- `type +0`: an object's type pointer is its first 8 bytes.
- `name [+8] +2 ::`: from the type, read the pointer at +8, add 2, and take the text up to `::`.
- `back 800`: an address belongs to an object that starts at most 0x800 bytes before it.

That is Fast Fusion's file: its objects point at a table of names such as `sPlayer::getPlayerName`. With it, Memory's **where** column reads `sPlayer+20` instead of a bare `heap+` address, and a pointer to an object shows the object's class.

A game that keeps no names in memory can name its classes by vtable (type pointer) instead, one line each, with no `name` line needed:

```
v1
type +0
class M+8E54E60 Monster
class M+8E54C70 MonsterHolder
```

- `class M+8E54E60 Monster`: an object whose type pointer is main+8E54E60 is a `Monster`. Write the address as `M+` or `main+` (it holds when the game moves in memory), or as a plain address.
- Breeze's **Class field** and field views read the same lines.

- Right-click a row > **Label this field**: give the field a name and a type (`coins`, `u32`). The where column then reads `sPlayer+20 coins`. Labels go to `field_annotations.txt` in the game folder, the file Breeze's field views use, so Breeze's **Class field** shows them too: on a game with `object_names.txt` it opens the object by name (`sPlayer [named]`) with the cursor on your value.
- An object can hold others inside it, each with its own type: Fast Fusion's `sPlayer` holds an `sSeriesResult` from +1C0, so the boost meter at +384 is both `sPlayer+384` and `sSeriesResult+1C4`. The label dialog asks which object the field belongs to, and a labelled field wins from then on.
- The pointer chain list names the object each chain ends in: `? > ? > sPlayer+384 boost`.

## Workbench

One address, followed from its value to the code that changes it: the steps of making a cheat in one place. Open it from any address with **Work on this address**, or type an address (hex or `M+`) and **Go**.

- **Top:** the value, live (hex, integer, float), with **Edit**, **Hold** / **Unhold**, **Bookmark**, and buttons to Memory, Field view and Pointer chains.
- **Left, who reads or writes it:** **Watch** starts a watch on the address (w, r or rw); each row is an instruction that touched it, the function it is in, where it was called from, and how often. It is the Watch tab's watch (gen2 on a Switch, the probe on the Lichii fork, emuhost), so the list is shared with that tab: **Clear** clears both.
- **Right, the instruction:** pick a row on the left to see that instruction with the code around it, then **Open in Code**, **Patch this instruction...** or **Hook here...**.
- **Bottom:** the cheats that write the address or the picked instruction, with the line that does it.

**Right-click any address.** Memory, Objects, Search, Bookmarks and a cheat's *What it does* line share one menu for the address picked: **Work on this address**, **Open in Memory**, **Open in tandem**, **Open in Code**, **Field view (the object here)**, **Watch who reads or writes it**, **Find pointer chains to here**, **Copy address**. **Open in Memory**, **Open in tandem**, **Open in Code** and **Field view** go to the other tab only when it can show the place: an address that cannot be read, one outside the game's code, or one no known object holds leaves you where you were, with a beep, the reason in this tab's status line and a red line over the tabs for 10 seconds (click it to hide it). On a Switch, where only one tab at a time keeps a connection, the other tab comes to the front first and says it there.

Tried on the Lichii fork (Disney Dreamlight Valley: a frame counter watched to the instruction that adds 1 to it); not yet on a Switch or emuhost.

## Objects

For a Unity, an Unreal, an RE Engine or a GameMaker game: the game's classes and objects, by name, with live values.

The tab reads one file from the game's folder: the field map for a Unity game, the profile for an Unreal one. When it is not there the status line says so: press **Build map** and Breeze makes it, then the tab loads it. For a Unity game on a Switch that takes a few minutes, with the progress in the status line, and Breeze stops the game for the job; the Unreal profile takes seconds. The same button builds a file again, after asking.

On an emulator **Build map** makes the Unity function map too, which is where the Watch tab's function names come from.

**Unity.** It reads the field map (the one Breeze's Main > **Unity** > IL2CPP map builds).

![The Objects tab on a class with static fields](./images/studio_05_objects.jpg)

- Left: the classes, filtered as you type. **with statics** keeps the classes that have static fields, which is where a walk through the game's objects starts.
- Pick a class: its static fields with their values now, then its own fields as a layout.
- Double-click a pointer to open the object it points at. Arrays and lists show their elements, a string shows its text. **Back** returns.
- Double-click a number to change it. Right-click: **Hold** / **Unhold**, **Copy chain** (the pointer chain from main), **Add to bookmarks**, **Add to Breeze's bookmarks**. **Add to bookmarks** takes several rows at once, and also what has no address of its own: a class's fields picked in its layout (no object) go into a `struct` of that class in the game's bookmark file, so any object of the class can be shown through it, and a method (from Methods) goes under **Methods** as its code (on a Mono game by its name, `{fn:Class::Method}`, found again every run).
- **has field** under the class filter keeps the classes that have a field of that name. Pick one and its matching fields are marked; with **matching only** ticked (the default) the view shows only them. When nothing in the view matches (an object opened from a pointer), every field shows.
- Right-click a value > **Find chain to this object**: the pointer chains from main to that value, for an object that has none of its own (one opened by Field view of an address). On a pointer, the chains to the object it points at. The search starts at every class's static fields and follows fields, arrays, lists and dictionaries whose type can lead to the object's class, as Breeze's Main > Unity > Find chain does. Right-click the chain it finds > **Make cheat...**. On Void Reaver (a PC game) the money's chain took 1.4 s. A value inside an array (a dictionary's entry, a list's item) gets the chains to the object holding the array, then its field: on Land of Glarefall the coins are `BagData.instance > basedata > _entries > [0].value`, `[[[[[main+4468F70]+B8]+0]+10]+18]+2C` (finding the holder takes one scan of memory, 3 s there). An entry's place in a dictionary can change when entries are added or removed.
- **Enums (Unity: Mono and IL2CPP).** A field whose type is an enum shows its name next to the number: `currentControllerState  4 (Jumping)`. Double-click it (or **Edit value**) to pick a name from a list you can filter, or type a number; **Make cheat...** has a **Names...** button for the value. Flags enums show as `A|B`. IL2CPP games read the names from the game's metadata in memory (the first view with an enum takes a second or two longer: the metadata is read once a session); a game whose metadata is protected shows numbers.
- **Name the indexes by an enum...** (right-click in an array or a list opened from the field that holds it): many games keep one value per enum entry in a plain array. In Sulfur, `EntityStats::entityAttributes` is read by `EntityAttributes`, so its rows show as `[60] Stat_MaxHealth`, `[62] Stat_MovementSpeed`. Pick the enum once; it is kept for that field in the game's `index_enums.txt`, and **Make cheat** takes the row's name as the cheat's name. Pick **(no names)** to drop it.

**Unreal.** It reads the profile (the one Breeze's Main > **Unreal** makes), then the game's own reflection data.

- The list opens on **(engine route)**: GWorld, the game instance, the local player, the player controller, the pawn and its movement component. Double-click one to open it.
- A few seconds later (longer on a Switch) the list has every class. **with instances** keeps the classes that have an object besides their default one. Pick a class: its objects, each with the object it belongs to, then its layout.
- **has field** under the class filter keeps the classes that have a field of that name; the fields of structs inside a class count too. It works for Unity as well.
- Right-click an object > **Find chain to this object**: the pointer chains from main to an object taken from a class's list, which has none of its own. Each chain listed was walked again and reaches the object. On an emulator it takes seconds; on a Switch it has not been tried.
- On a value (an int, a float, also inside a struct) it finds the chains to the object that holds the value, then adds the value's offset. In Professor Layton, `TotalPoint` came out as `OwningGameInstance > m_GameManagerInstanceList > [+50] > m_CurrentSaveGameUserData > SaveUserData.SaveDataBasicData.BasicParam.TotalPoint`, 4 pointers from the engine route.
- Right-click a value > **Make cheat...**: the row's chain and a value as cheat code, to copy or to add to the game's cheats, off. As the value, `= MaxPotionCount` (another field of the same object, by name or as `+8E8`) keeps it equal to that field: a count to its cap, read again on every pass; both must be the same type. **When turned off, write:** is what turning the cheat off writes back, once, at the place the chain reaches then: it starts ticked, with the value read now (the game's own), so a cheat that sets a speed or a multiplier puts the normal one back. **Edit...** changes it (the value pop-up); untick it for none (a copy cheat starts unticked). Every Make cheat has this row: Objects, Memory, Pointers (ticked when one chain is picked, with the value at its end now) and Bookmarks. It goes in the cheat as a block that never runs (`C046E5E0` ... `20000000`) after the cheat's code: Breeze, Lichii, emuhost and pchost write it when the cheat goes off (the Cheats screen, Studio's Off, PC connect), and other cheat VMs skip it. A full example: [breeze_studio_cheat_walkthrough.md](./breeze_studio_cheat_walkthrough.md).
- An object shows its properties with its parents', structs in place, structs inside structs too (up to 6 deep). A pointer says what it points at, an enum value has its name, a bool is its one bit. Double-click an array, or a struct of more than 120 fields, to open it.
- **offset** is always counted from the object's start, as the Memory tab names the place: in Professor Layton and the New World of Steam, `TotalPoint` is `+238` in `SaveGameUserData`. **sub offset** says the same one struct at a time, `+80+1B0+8+0`: `SaveUserData` at +80, then `SaveDataBasicData` at +1B0 in it, `BasicParam` at +8, `TotalPoint` at +0. The column shows when a row is inside a struct. A struct opened on its own keeps both, and its title names the object it is in.
- A row reached from the engine route has a pointer chain from main, for **Copy chain** and the bookmarks. An object picked from a class's list has only its address.

**GAS attributes (Unreal).** Many Unreal games keep the player's stats in the Gameplay Ability System: health, armor, ammo, XP, cooldowns, gold multipliers. **(attributes, GAS)** at the top of the class list shows them all, as Breeze's Main > Unreal > Attributes does.

- It finds the ability system component on the pawn (or its PlayerState, or the player controller), then every attribute set in its SpawnedAttributes. All of it comes from the game's reflection data, by name and by type.
- One row per attribute with its Current value, and in **what** its cap and its Base when that differs. Attributes at 0 are hidden; the last row shows them. Double-click a value to change it: Base and Current are both written, or the game puts the old value back.
- The cap is found by name: `HealthMax`, `MaxHealth`, `CurrentAmmo` to `MaxAmmo`, `HealthPower` to `MaxHealth`. Right-click > **Set the cap of this attribute...** when the name says nothing. That is saved per game in `studio/views/<TID>_gas.txt`.
- **from** says what a cheat on it should do: **fill from cap**, **set**, **multiplier**, **cap** (of another attribute), or **changed by the game** (Current differs from Base and nothing caps it: something in the game changes it, and a cheat would fight that).
- Pick several rows (Ctrl / Shift), right-click > **Make cheats (attributes)...**: one line per attribute with a cheat name, what it does (fill from cap, set, leave out), the value and an **off cheat** that writes back the value read now. A multiplier starts at 10. The code of them all shows below. **Add all to the game's cheats (off)**, then **Try them**: each cheat on for a second and its value read back (a fill cheat after its value is halved), PASS or FAIL, all left off. The Cheats tab's **Save to SD** writes the file.
- The cheats pick a set by its place in SpawnedAttributes. Studio notes the set's class when it adds cheats, and the view's title starts with SET MOVED if another class is there later.
- On Revenge of the Mage (a PC game, UE 5.8): one set, 114 attributes, 49 not 0. Infinite health, armor and a gold x10 with its off cheat made this way all passed Try.

**RE Engine (Capcom).** The game's C# is compiled ahead of time, and its names are in a type database (TDB) inside the game itself. Studio reads it: **Build map** reads the game's main module (about 220 MB, about 30 s on an emulator) and writes `re_field_map.txt` and `re_function_map.txt` to the game's folder. Nothing on the console or the host is needed for it, only a host that reads memory in bulk (an emulator, pchost). Version 78 of the database is read so far (Mega Man Star Force Legacy Collection).

- Everything of the Unity view works the same: the class list, **with statics**, objects by pointer, arrays and lists, **has field**, **Find chain**, **Make cheat**, **Instances**, **Methods** (and the Code tab's names).
- Statics are at fixed places in main, so a static's chain is `main+X` and a cheat from it needs no root. The game's managers are `ace.GAElement`1<Manager>::_Instance`: pick that class and double-click `_Instance`.
- A class's objects are found by the type pointer they start with; the class of any object comes from that pointer, so a generic one (`List`1<app.Foo>`) is named exactly.
- Code: a method is called with the object in `x1` (`x0` is the thread context), so a getter reads `ldr x0, [x1, #off]`.
- On Star Force 3 Find chain to the money (`app.rr3.Define.ZENNY_WORK`) took 2.1 s: `GAElement`1._Instance > Ex_cItemBag > mZennyMgr > mpWork`. Its `Raw` value has a checked copy, `Secure` = `Raw` XOR 0x02312890 (`cItemZenny::isCrook`), so a money cheat writes both.

**GameMaker (YYC).** A GameMaker object has no fixed fields: each one keeps its variables by name in a table of its own, and the names are in the game's main module. No map to build: the tab reads them when it opens (The Slormancer: 7,157 names, the global object and 517 instances of 36 objects in under 2 s, on Lichii).

- The list starts with **(global)**, the global object's variables (`global.x` in GML), then every game object that has instances now (`obj_hero_mage`). Pick one: its only instance's variables, or a list of its instances to open.
- Each variable shows its value and kind: `real`, `bool`, `int32`, `string`, `ref` (a handle), `array`, `struct`. Functions and variables never set are hidden. Double-click a number to change it, double-click a struct or an array to open it (an array's elements are `[0]`, `[1]`..., each with its chain). **has field** keeps the objects that have a variable of that name.
- **Object at** takes any address: a GameMaker object opens; a value (a Search candidate's address) opens the object that holds it, the variable picked. **Field view** from Search or Memory does the same. The Slormancer's mana, found by a search for 406, opened as `obj_hero_mage.the_mana`. A value inside an array opens the array with its element picked: a search for the essence, 2150, gave `global.essence[2]`, with its chain from main (2.5 s).
- A global's chain goes from main through its slot in the table, `[[[[main+3074858]+8]+10]+6B00]`, so **Make cheat** works on it at once. An instance has no chain of its own: right-click a variable > **Find chain to this object** runs the pointer scan to its instance (under a second on Lichii) and lists the chains on a Results page, each a live row of the variable for **Make cheat**. Which chain lasts after the game restarts only a second run tells (Memory > Find pointer chains to here keeps the ones that still land).
- A variable keeps its slot in the table while the object lives; Breeze saw them stay put within a session.
- **Make anchor** (right-click a variable of an object > *Make anchor: this object from main*). An instance has no pointer from main, so its chains start at its address, good for this run only. An anchor is two cheats: `[anchor <object>]` hooks the start of one of the object's per-frame events (its own Step or Draw, or a parent's when no other live object has that parent; the dialog lists them) and keeps the instance there (the event's x0) at a free place after main's .bss; `[anchor <object> clear]` writes 0 there, last in the list. The object's variables then have chains from main (`[[[[main+3302EA0]+8]+10]+AA0]` is The Slormancer's mana), and Make cheat makes cheats that write only while the object lives: each pass the cheats before the clear read the instance the game set since the last pass, and when the object is gone the slot stays 0 and the chain stops at its first hop. A cheat after the clear would only ever read 0, so Make cheat moves the clear back to the end after it adds a cheat through an anchor. Making it again keeps its place in main and its cave. The anchors are kept per build in `gm_anchors.json`. A variable's slot was the same in 98% of instances of an object; the ones that moved were in objects whose tables had grown to different sizes.
- **Memory names.** On a GameMaker game the Memory tab names what is on its page: a variable's value (`obj_hero_mage.the_mana (real)`, shown as f64; an int32 or int64 as one) and its kind word, the elements of the global arrays (`global.essence[2]`, arrays in arrays one level down), an instance's header (vtable, variable map, game object) and each entry of a variable table (where its value is, its id). A game's values sit together, so a page shows the neighbours too (mana's page: `the_health`, `healthbar_queued`). The list of where every value is takes under a second (The Slormancer: 137,327 values) and is made again after 10 seconds, as rooms recreate instances.
- **Function names.** The game keeps a table of its GML events and scripts with their code. On an emulator or a PC host, which has no **Prepare** step, Studio writes `gm_function_map.txt` from it, with the function starts from main's unwind table, the first time the Code or Watch tab opens the game (The Slormancer: 4,677 functions, about a second). Code and Watch then name GML code: the mana is changed in `gml_Object_obj_parent_lifeform_Step_0`. Code of the GameMaker runtime itself has no names (the runtime is stripped): a value's add or store often runs in a runtime helper, with the GML function as its caller.

**Field view of an address.** "Field view" on a Search candidate or a Memory row opens the object that holds the address, with the field at it picked. On Unity an address inside an array opens the array with that element's field picked; an element type the map does not name (a dictionary's `Entry<int, int>`) is read from the array's class in memory. On Unreal it needs the class list: sent before the list is read (right after Studio starts), it waits for it, and the status line counts the seconds.

![Field view of a searched address](./images/studio_field_view.jpg)

- Right-click a row: **Open in Memory** and **Watch this address** hand the row's address to those tabs.

**Show fields in the rows that point at their object: Extract** (Unity). An array or a list of objects shows a column of addresses, which says nothing. Extract, as in Breeze's field view, picks the fields that say which object it is, and every row that points at an object of that type then shows their values in the **what** column: the list reads as names.

- **The chain bar** over the fields shows where the object is, as Breeze's field view writes it: `Chain: main+8B1C370 > _playerStats > <Regen>k__BackingField` (the slot in main, then the field each hop reads). Click a part to open that object; right-click it to open it (or the slot in main) in Memory, or to copy its chain. An object with no chain from main shows the pointer fields you opened to reach it instead.
- **Start a pick session**: right-click a pointer row > **Extract: pick fields to show on rows of this type...** (it opens the object), or click **Extract: pick fields for rows of ...** at the end of the chain bar for the object shown. The bar marks where the session started (`[Extract]`), a line under it says which type it is for and what is shown.
- **Pick**: select a field and press **Space** (or right-click > **Extract: pick / unpick this field**); Ctrl / Shift select several, picked or unpicked in one go. Press it again to stop showing a field. A pointer is a step on the way: double-click it and the session goes on in that object, so a value any number of pointers in can be shown, and as many fields as you like.
- **Also on the objects in between** (ticked): a pick goes to every type from the session's start down to the field, each with its own shorter path. Picking `_val` in `_playerStats > <Power>` from a character shows Power's value on the character's `_playerStats` row, on every row that points at a `PlayerModifierStats`, and on every row that points at an `EggFloat`. Untick it for the session's type only.
- **In the what column**, hold the mouse over the values for what each one is: the fields it is read through and its value (`<Power>k__BackingField > _val = 1.55`), one a line. Double-click one of them to open the object it is read from, the cursor on its field (Back returns to the row you were on).
- **Make cheat on a shown value**: right-click one of the values in the what column; the menu reads **Make cheat: _val...** and the cheat writes that value, through the pick's path (no need to open the object). Pick several rows first (Ctrl / Shift) for one cheat each: the dialog shows the first, named after its row (`Power _val`). Edit its name and value and the rest follow: the row's word in the name is changed to each one's (`Power x2` gives `Area x2`, `Speed x2`), the value is the same, and each off value is that cheat's own value now (unless you change it with Edit..., then all write that). **Add** adds them all, off.
- **The `*`** before a field says it is shown in the rows of some type: its own object's, or one this object was reached from (on the chain bar). Click the `*` to show it nowhere: every pick of that field along the chain is taken out at once.
- **Done** ends the session; so does going above where it started. Picks are written at once, to the same file as Breeze's Extract (`field_extract.txt` in the game's folder), so what you pick here shows on the Switch and the other way round.
- Tick **picked only** to hide the rows that show nothing, which turns a long array into a short list. Right-click > **Extract: show this field in rows of** still picks one field for one of the types, without a session.

**Methods** (Breeze's Field view > Methods). The **Methods** button opens a page of the **Results** tab (with a filter) with the functions of the class in view (or of the object's class), then each parent's, from the game's function map: the IL2CPP map, Mono's compiled methods (`mono_function_map.txt`) or the Unreal map. A method with many copies (a generic class's code for each type it is used with) is one row, "25 copies"; on a Mono game the runtime lists the methods that have not run yet too, "not compiled yet" (right-click > **Compile now** gives one an address). Double-click a method to open it in Code. Right-click: **Who uses it**, **Break at its start**, **Watch its start** (a Switch), **Copy name**, on Mono **Use as a root** (`fn:Class::Method/n`). **has method** under the class filter keeps the classes with a method of that name. The button again shows the fields.

**Instances** (Breeze's Field view > instances, Unity IL2CPP). The **Instances** button opens a page of the **Results** tab for the class (one per class; it keeps its list while you open objects, until **Refresh**; **find value** keeps the objects that have a field equal to a number now, every field read again, and the fields that matched become columns) that lists every object of the class in view and of its subclasses (a Switch: Breeze's own scan; other hosts: a value search for the class pointer, every place that holds it where an object starts, with no limit on how many). Each one is asked who points at it: **live** = a static or an object that is itself held, **live?** = held only from a stack or native memory, **stale?** = nothing points at it, or only objects nothing points at (a dead object the GC has not swept yet: its values are old). The "what" column names the holder (`CustomUnitData.stats[2]`, `CardManager.AllCards[9]`) and the object's first values, its own class's fields first. Live ones come first; double-click one to open it. A **struct** class (a value type, such as an ECS component: Dawn of War IV's `Health`) has no objects of its own: Instances lists the values in its arrays instead, one row for each element that is not all zero, grouped by what holds the array (`Table._storages[]`) and with the same columns and **where** filter (`Current > 1000, _modifiedMax == 1430` found the one unit in 199 values); double-click opens the array. On an emulator or a PC game up to 3,000 are checked through the host's pointer index (Hadean Tactics on Lichii: 833 Units found in 0.6 s and all checked in 4 s); a Switch has no index, so only the first 8 are checked there. Above the list, **held by** groups the objects by the field that holds them, arrays, lists and dictionaries climbed through to their owner (`UnitManager.unitPool[][]`), with stale and stack-only objects as their own groups: pick one or more to see only those (Hadean Tactics: 833 Units, of which 623 in `UnitManager.allUnits[]` and the 7 of the battle in `UnitBehaviour.unit`). **Columns...** picks fields of the class to show as columns, read again every 2 seconds for the rows in view; click a heading to sort by it, and right-click a cell for **Only rows where** or **Hide rows where** that value (right-click a holder: only that group). **where** filters in words: `currentHp > 0, team == 1, uniqueId != ""`, with `==` `!=` `<` `>` `<=` `>=` and `~` (contains). Groups, columns and the where text are kept per class for the next time. Double-click an object to open it in the Objects tab; right-click also has the address links (Memory, Watch, Code...).

**PlayMaker FSMs** (Unity). PlayMaker (Hutong Games) lets a game's makers build its logic as state machines instead of C# code, and such a game often keeps values in the machines' named variables rather than in fields of its own classes (Hollow Knight's enemies and bosses, for one). The **PlayMaker FSMs** button shows when the map has `PlayMakerFSM`. It lists first the variables shared by every machine (`PlayMakerGlobals`), then each machine running now (`PlayMakerFSM.fsmList`): its name, its active state, and its variables, one row each (`float speed`, `bool inRecallZone`, a vector's x / y / z), with live values. Double-click a value to change it. Every row has a chain from main, for **Make cheat**, **Copy chain** and the bookmarks. The list follows the scene, so a machine's place in it (and the chain through it) can change when the game loads another scene; a global variable's chain does not go through the list. Double-click a machine's row to open its `Fsm` object (states, events, the owner). On Eclipse: Edge of Light, 76 machines and 73 variables (62 of them global, such as which parts of the world are loaded) in a fraction of a second.

**Who uses it** (from Methods or Code). Two lists: **Shares this code**, every Class::Method compiled to the same address, and **Calls it**, every call to it with the function and class it is in. Shared code is listed when the map was built with `il2cpp_shared_functions.txt` beside it (Breeze and the hosts write it with the function map from the release after beta129.06); an older map names one class per address. On Nocturnal 2 the file is 2.8 MB (42,954 names), and `ICollection.get_Count`'s code serves 576 names. Calls: main's code on a Switch and an emulator, all executable memory on a PC game (the DLLs and Mono's compiled code too). Double-click a sharer for its class, a call for its code.

Not yet: dictionaries in the Unity and RE Engine views (Find chain walks through them), enum names on RE Engine, and other engines.

## Results

What **Find chain**, **Methods** and **Instances** (the Objects tab) found, a page each. They used to take the Objects view's place, so **Back** or opening an object lost a search of a minute. Now the Objects view stays where it was and the page stays until you close it (the same search again replaces its page).

- **filter**: only the rows with all its words in their name, type or value (`shoot` keeps 14 of a Weapon's 531 methods).
- **Refresh** reads the values again; **live values** does it every second for the page in front. **Search again** runs the search again.
- Double-click a row as in Objects: a method opens in Code, a pointer opens its object in Objects, a value is changed. Right-click: **Open in Objects**, **Edit value...**, **Copy chain**, **Add to bookmarks**, **Make cheat...**, and the address links (Memory, Watch, Code...).
- **Find chain pages are kept per game** (`studio/views/<TID>.results.json`). A chain starts at a static, so it still leads somewhere after the game is started again: the next time Studio opens the game, the page comes back with each chain read again, and one that does not reach any more shows no address.
- Methods and Instances pages last while Studio runs (their addresses are this run's).
- Find chain shows what it is doing while it runs. Before the walk it works out which classes can lead to the target: that took 122 s on Sulfur's 30,522 classes before Studio 0.14, now 1.2 s.

## Watch

Questions about the running game. Which ones there are depends on what Studio is connected to:

- **A Switch**: the first two and the last two below. All four use the gen2 fork, which runs one watch at a time: starting one ends the one before. The game must be running, so hide Breeze first.
- **The Lichii fork and PC games (pchost)**: *Who touches an address*, *What code ran* and *Break and trace*.
- **emuhost**: *Who touches an address*. Its breakpoints and stepping are in the [Code](#code) tab.

### Who touches an address

Every instruction that reads or writes an address, with the function it is in, who called it and how often. Select a row to see the instructions around it and the return addresses on the stack.

![Who touches an address](./images/studio_06_watch_address.jpg)

Give the address, the size (1, 2, 4 or 8 bytes), `w`, `r` or `rw`, and how many return addresses to record (**stack**), then **Watch**. The list follows by itself. On an emulator or a PC game **Watch** adds a watch beside the ones already on, and all of them keep their rows until **Clear**: the list shows **the newest watch** by default, and the **address** column says which address each access hit. **show** picks **all watches** (the older watches' rows in grey) or only one of them; the line at the right names the newest and the older watches and how many rows are shown. **Stop** takes every watch off and keeps the rows, **Clear** removes both.

### What code ran

A one-time break on every function of the game. **Start**, wait for the count to settle, **Mark**, do one thing in the game: **new** lists the functions that thing called for the first time, with who called each. **classes new** names the classes instead.

![What code ran](./images/studio_07_watch_code.jpg)

The game stutters for the first seconds while the code that runs all the time is found. **Stop** when done: the breaks are in the game's code until then.

**On a PC game (pchost)** it works the same way: pchost writes a one-time break (`int3`) on the first byte of every function of the game's main module (its `.pdata`; GameAssembly.dll for an IL2CPP game) and takes each out at its first call. **Count calls of the selected** keeps a break on for that many calls. The **this** column is the first argument at the first call (`rcx`): for a method, the object it ran on. Right-click > **this (the object)** takes it to Memory or Field view. This writes the game's code, so a game that checks its own code (a protected exe) may notice. Stop pchost with Ctrl+C or by closing its window, never by killing it, while the watch is on: it takes every break out before it lets the game go; killed, the game crashes at the next break.

### Break and trace

On the Lichii fork and on a PC game (pchost). On a Switch use Breeze's own Gen2 Action menu, and on emuhost the Debug row of the Code tab.

A breakpoint holds the thread that reaches it; the other threads run on, so the picture usually stops while the sound goes on. Set one by typing an address and pressing **Break**, or right-click:

- a row of **Who touches an address**: **Hold at the next hit on this call path** (only when it is called the same way as in that row) or **Hold at the next hit of this instruction, any path**
- a method in Objects' **Methods**: **Break at its start**
- a line of this panel's code pane, a trace row or a caller in the call chain: **Break here**

While a thread is held the panel shows the code around it, the registers (the ones that changed in red) and the stack.

- **Continue** lets it go. **Step** runs one instruction. **Step over** runs a call to its return. **Step out** runs on until the function returns; right-click a caller in the **call chain** to run until that one is returned to.
- **Trace** runs the next instructions (200 unless you say otherwise, 20000 at most) and lists each with its function and the registers it changed. Click a row for the registers at that point. With **over calls** ticked a call counts as one instruction.
- **Set register**: write `x0=1F` (hex) and press the button.

**Clear all** then **Continue** when done.

### Which fields are used

Every byte of one object is watched, and the fields the game reads or writes appear, named, with their values.

![Which fields are used](./images/studio_08_watch_fields.jpg)

Give the object's address and **Start**; for a Unity object the size and the names come from the field map. **Sweep** goes on with only the bytes not seen yet, at full game speed. **Mark**, do one thing in the game: what it touched is highlighted. Double-click a field to carry it to *Who touches an address*.

### Which methods run

Type part of a method name (a class such as `PlayerStats::`, a namespace, or a word such as `Damage`) and **Start**. Each method is listed as called or not, with its first caller and **this**: the object it ran on.

![Which methods run](./images/studio_09_watch_methods.jpg)

That object is a live instance of the class, found with no search: right-click, **Watch this object's fields**.

## Code

The disassembler and the debugger of the [PC app](pc%20connect%20app.md#the-disassembler): the function list, a whole function at a time, callers, the C view, breakpoints, stepping, registers.

![The Code tab](./images/studio_10_code.jpg)

**Class of this function** (right-click a line): the Objects tab's Methods list of the function's class, the function picked; **Who uses this function...** lists who shares it and who calls it (see Objects). On a Mono game the Code tab names the compiled methods (`mono_function_map.txt`, this run's addresses), and **Callers** of one searches all executable memory.

**Memory used** (also on the right-click menu) opens the Memory tab at the address the current line's instruction reads or writes. A fixed address works at once. One that goes through registers, such as `[x19, #0x18]`, uses the registers of the stopped game; on the Lichii fork and on emuhost, with the game running, it catches them the next time the line runs, and the game goes on.

**Instruction watch** (F8 on a line, or the pane under the listing): which addresses an instruction uses each time it runs. The register and the offset are read off the instruction (`ldr w8, [x19, #0x30]` watches x19+0x30); each row is an address with its hit count and what it holds now. Right-click a row to open it in Memory, to watch who touches it, or to break at the instruction for that value only. On a Switch this is gen2's instruction watch; on the Lichii fork the tab runs it from the PC; on emuhost emuhost runs it, with a breakpoint that stops the whole game for a moment each time the line runs (it comes off after 20,000 runs). In the Watch tab, `x0` to `x30` in the mode box of *Who touches an address* starts one too. **also** (next to show as) adds columns read from the same register at other offsets, each with a type: `+78 f32, +48 s32` shows a unit's mana and team beside the HP the instruction reads (up to 6; types as show as, plus `hex`). They are read again with the rows and remembered. **regs** (PC games, pchost 0.8) makes a row per address AND the values of up to 4 registers, each a column: `rcx rdx` on `mov eax, [rcx+rdx*4+10]` tells each object and index apart, as Breeze's watch keeps each caller apart. With the Objects tab's map, a register that points at an object shows its class, and **what it is** names the field at the address (`Unit.<isInvulnerable>k__BackingField`).

**The listing on a PC game** shows one function. The mouse wheel past its top or bottom goes on into the code before or after it, a function at a time. Code a JIT made (a Mono game's) starts at its method's first instruction, asked of the running game, and a cheat's cave shows from its first byte, its jump back as the address it goes to. When the game stops at a break, Studio comes above the game's window and stays there until the game runs again (then **On top** is as you set it); stepping follows the game into a cave or a DLL.

**Patch this instruction** (right-click a line): what the instruction becomes, picked from suggestions worked out from it (subtract nothing, add instead, always true or false, always or never jump, nop) or typed. It makes one cheat that keeps the game's instruction, so Breeze can put it back when the cheat is turned off; naming a cheat that is already one adds this patch to it. On the **Cheats** tab, **Edit source** on such a cheat (made here, or by Breeze's Patch into cheat) shows its patches as instructions, under a label `M+1234:` (`R1+1234:` in the module R1 points at) for each run of next-door instructions: change them, add lines or another label for another place, or remove lines, then **Replace cheat** puts them into the same cheat (its place, on or off and key kept). The game's instructions stay recorded in it; where a removed patch is still in the game, the game's instruction goes back.

**Hook here** (right-click a line): make an ASM cheat at that instruction. A script editor opens with the usual cave: your code, then the hooked instruction itself (the instruction the hook replaces), then `b code1+4`. Its first lines say which registers your code may use without saving them, and whether the flags (`cmp`, `tst`...) may change: the game writes those registers before it reads them, or does not read them before the next call or return. **Check** assembles it on the PC and shows the cave instruction by instruction; **Add cheat** adds it to the game's cheats (off unless **turn it on** is ticked); the Cheats tab saves it. The cave goes in the unused end of the game's code (main), in the lowest gap between the other cheats' caves that it fits in. When main has no room it goes in the unused end of another code module in a branch's reach (sdk, subsdk), and last in the small module just below main (rtld), written through R1 as Breeze's Add ASM does (the listing shows it as `M-3D30`); when nothing has the room the editor says how much is free where. **To choose the place yourself**, write `cave_start = 0x1234` (from main, as in Breeze) on a line of the script: the cave goes there, and the status line warns when another cheat writes there too or when it is over the game's own code. It works on every host: a Switch, the Lichii fork and emuhost. Add cheat also keeps the script: `studio_hook_sources.json` in Breeze's folder for the game on the host, under the cheat's name, with the hook, the cave, the game's instruction and the build. On the **Cheats** tab, **Edit source** opens Hook here on it again (the instruction taken from the cheat's own restore word, so it works with the hook on), and **Replace cheat** puts the new words into the cheat picked there (several can share a name) and its cave; the Cheats tab shows the new code at once. **Add as new** makes the edited script a cheat of its own instead, with a cave of its own above the others, and leaves the old cheat as it was (a key condition on the old one is not carried over: give the new one its key on the Cheats tab). **Add cheat** with a name already in the list asks first: replace that cheat, or add another of the same name. A cheat renamed on the Cheats tab keeps its source: Edit source finds it by its hook and cave addresses and keeps it under the new name. A hook cheat with no saved source (made by Breeze's Add ASM, by Studio before it kept them, or taken from a cheat file) gets one rebuilt from its words: the cave disassembled, its jumps and literal data inside it as labels, the jump back as `b code1+4`, and any word that would not assemble back the same as `.word`; Replace cheat then saves it. A cheat with two hooks, or whose cave has a gap, still has none. **Hook sources...** (Cheats tab) lists every saved source of the game, also of cheats that were deleted, with the script: open one in Hook here (Replace when its cheat is in the list, Add to make a deleted one again), copy the script, or delete the source. What is free is decided by the cheats in the list, on or off, and by where the game's own code ends (Breeze's `cave_floor.txt` in the game's folder; Studio makes it when it is missing), so a deleted cheat's space is used again at once. Two exceptions wait for a game restart: a cave its hook still jumps to, and one that calls a game function (the game may still come back into it). **Delete** on the Cheats tab puts the hooked instruction back, as Off does. A replaced cheat keeps its own cave up to the next cheat's, and when it grows past that it moves to another place with room by itself (the status line says from where to where); other cheats' caves are never moved. Under a debugger break Hook here takes the game's instruction from the debugger, and refuses when no debugger can say what is under the brk.

**Bookmarks** (Ctrl+B on a line, or right-click > **Bookmark this line**): the line is shaded and kept for this build of the game; Ctrl+B again removes it. Right-click > **Bookmarks...** lists them: double-click one, or **Go to**, to jump there; **Remove** deletes one.

**Names from RTTI** (More menu): for a Switch game with no names, made from its C++ RTTI (Havok, the SDK's `nn::`, any classes built with RTTI). Main's unwind table gives every function's start and length, the type names lead to the vtables, and each virtual function is named `Class::vfN` (slot N of the base-most class that has it; C++ keeps no method names), a `this` adjuster `thunk to ...`, code shared by unrelated classes a shared stub. It writes `native_function_map.txt` (`Name = main+0xRVA | size=0x40`), a `class` line per vtable in `object_names.txt` (so Memory names those objects) and the function starts, in the game's folder; the Memory and Watch tabs show the names when opened again. **Name this function...** (right-click) names the function the cursor is in by hand, in the same map: a hand name wins over a made one and stays when Names from RTTI is run again; an empty name takes it off.

The toolbar: **Go**, the back and forward arrows, **Function** up and down, **Callers**, **Decompile F6**, **Refresh ^R** and **Find**. The Code tab keeps the code it has read, so a hook or patch an ASM cheat writes later shows only after **Refresh** (or Ctrl+R) reads it again. **More** has Reload (the same), Memory used, Copy, Save, the instruction words and the font size. The Debug row shows only on a host with a debugger.

**Pause** stops the whole game and **Run** lets it go (and lets go a thread held at a breakpoint); they work whichever tab paused it. On the Lichii fork and on emuhost the Debug row works too: breakpoints, Run to, Step, Over, Continue, the registers and the vector registers. In the register panel a click shows the memory at a register, a double-click changes it in the same value pop-up as the other tabs (decimal, hex, float and double boxes; on **Float**, the lane clicked), and a right-click has: **Open in Memory**, **Follow pointer** (memory at the address it points to), **Go to the code** when it holds an address in main's code, change, copy, and the places every tab can take an address (Memory, Workbench, Objects' field view, Watch, Pointers).

## Files

The PC app's two-panel file manager: the SD card on one side, the PC on the other. With a host on this PC (Lichii, emuhost, pchost) the left side's path box shows the full path on the PC (the SD card's folder is found next to the host's program; a sdmc:/ path typed there still works), and both sides have it: a right-click gives Windows' own menu, as Explorer has it: open, open with, the programs that add to it (an editor, 7-Zip...), copy, cut, delete, properties; Shift+right-click for the extended one, and a click on no file for the folder shown. Rename uses the tab's own (F2). It is the classic menu (Windows 11's "Show more options"); Send to may stay empty.

Both lists show the newest file first. Click **Name**, **Modified** or **Size** at the top to sort by it, and again to turn it round; Studio remembers the choice. Folders stay on top. The times of a Switch's files need a Breeze that sends them (beta129.11 or later); from an older one its files are by name, and a Switch gives no times for folders.

**View (F3)**, or a double-click on a file, shows a text file in a window of its own, from either side: find, wrap, copy, no editing. A large file opens with its first 1 MB; **Read more** gets the next.

**Take screenshot** (F12) saves the game's screen as a 720p JPEG (1280x720 for a 16:9 game), named after the game and the time, in the folder the right side shows. From a Switch it is the game alone, even with Breeze in front (PC connect's `capture 6`); from a host on this PC (pchost, Lichii, emuhost) it is the game's window, taken even when another window covers it (not when it is minimized).

![The Files tab](./images/studio_11_files.jpg)

## Emulators

Studio is not only for a Switch. The same window works with a game running in an emulator on the PC, when something there answers Breeze's PC connect protocol; give `127.0.0.1` (or `127.0.0.1:port`) as the address. Studio asks the other side what it can do and shows only the tabs that apply; there is no Screen tab, because there is no Breeze screen. [PC Connect](pcconnect.md#other-hosts-emulators) describes the two kinds of host: an emulator with Breeze's core built in, and `emuhost`, a small program that runs beside an unmodified emulator of the yuzu family and uses its GDB stub.

- A game's files are in `switch/breeze/cheats/<title id>/` on the emulator's SD card. Breeze running inside the emulator uses that folder too, whatever its setting, so names, labels and maps made in Studio are where Breeze looks.
- **emuhost** (for an emulator without Breeze's own PC connect) is released with Studio: `emuhost_<version>.zip` on the [latest Breeze Studio release](https://github.com/tomvita/Breeze-Studio/releases/latest).
- The Files tab names the game's folder on the PC after the game (emuhost reads the name from the emulator's window title).
- **Save to SD** in the Cheats tab starts the cheat file the way Breeze does: a `[Breeze ... TID: ... BID: ...]` line and your signature from Breeze's settings.
- **Find pointer chains to here** (Memory tab) works only here, not with a Switch yet.

## PC games (pchost)

Studio also works on a game that runs on the PC itself (64-bit Windows), through `pchost`, a small program that attaches to the game's process. Start the game, then `pchost.exe` (double-click it, or run it with part of the game's name, `pchost elliot`): with no name it lists the programs that have a window and you type the game's number. Then connect Studio to `127.0.0.1`. A Unity game's code is in its `GameAssembly.dll`, so there main is that dll, not the exe. [PC Connect](pcconnect.md#pchost) and pchost's README have the details.

- Search, Objects (Unity and Unreal), Memory, Pointers, Bookmarks, Cheats, Engine, Watch (with **Break and trace**) and Code work. There is no Screen tab. **Files** has the `pchost_sd` folder on its left side.
- The **Code** tab reads x86-64: functions come from the exe, calls and jumps are named, `[rip+X]` shows the address and what is there, and **Callers** works. The instruction watch (F8) works too: pchost runs it on a debug register (the game's code is not written), and each run stops only the thread that ran the line, for a moment. Register `rcx` at a function's first line lists the objects it ran on (on Windows the object is the first argument). **Patch this instruction**, **Hook here** and Decompile are for Switch code and stay off.
- **A 32-bit game** works too (pchost 0.9p; its list marks one "(32-bit)"): search, pointer scan, pointer cheats, watches, breakpoints, the Code tab and AOB code cheats. Its pointers are 4 bytes and its registers are `eax` to `edi`, and Studio follows by itself. Such a program has no list of its functions, so Studio finds them by the calls to them, and a few can be missing. Its code also holds whole addresses that change at each start of the game: **Make AOB hook** warns when an instruction you replace has one. Unity and Unreal object views, the Mono maps and the `ptr` search conditions are for 64-bit games.
- In the **Watch** tab a row's instruction is the one *after* the access (a PC stops after the instruction has run); the code beside the row marks the one that made it.
- A breakpoint holds the thread that reaches it while the rest of the game runs on; if that thread runs the game, the game waits until you press **Continue**. Breakpoints and watches share the PC's four debug registers. The registers show as `rax` to `r15`, `sp`, `pc` and `eflags`. **Float** shows the XMM registers, where a game keeps its float values, as `v0` to `v15` (`v0` is `xmm0`; pchost 0.8b).
- **Code cheats on a PC** are found by their bytes when they are turned on (an *AOB* cheat, as in Cheat Engine): a Mono or .NET game's code is somewhere new each run, and a native game's moves with an update. In the **Code** tab, right-click an instruction > **Make AOB hook**: the cave starts as the instructions the hook replaces (so as it opens the cheat changes nothing: edit it), and the pattern grows from the hook until it is found once in the game's code, with wildcards over the bytes that change from run to run. **Check** assembles the cave and searches the pattern; **Add cheat** adds it (turned on, it says where pchost put it). The cave is copied next to the hook, so it may not jump, call or use `[rip+X]` outside itself; Check says so. Code a JIT made (a Mono game's) can be opened in the Code tab by its address, from the Watch tab or typed into Go. **turn it on** starts unticked. On a Mono game the dialog fills in **Mono method**, the method the code is in (with its parameter types when it has overloads): the cheat then holds it (pchost 0.8), and when the game has not run that method yet pchost has it compiled and hooks it before it ever runs (a weapon's Shoot is compiled at the first shot, so without it the cheat waited for that). pchost 0.8 also remembers where each pattern matched, as the module and offset (`aob_offsets.txt`), so a cheat in the game's own code turns on at once the next time, and it takes its hooks out when it closes.
- **Import CE table** (Cheats tab) adds a Cheat Engine table's AOB injection scripts as such cheats, off; `python studio/aob_cheat.py <table.ct> --add 127.0.0.1` does the same from a command line. CE's numbers are hex (`mov ecx,100` is 256). The form is in pchost's README.
- **Toggle keys**: pchost can turn a cheat on and off with a key, as a trainer does (a high beep for on, a low one for off), while the game is in front. The Cheats tab's **toggle** column shows each cheat's key; **Toggle key...** sets one (F1, Ctrl+F2, Num5, Pad Select+Up; empty for none). pchost's cheat window sets them too (click the Toggle cell, press the key) and has **Auto keys** for F1, F2, .... They are pchost's, kept in `hotkeys.txt` beside the cheat file, not part of the cheat; a condition key (**Condition key...**) is inside the cheat's code and goes with it to a Switch.
- A Unity game built with **Mono** (not IL2CPP): the **Objects** tab works from the map pchost gets from the game's own Mono runtime (`monomap`, a fraction of a second), made by itself when the tab opens and again whenever the game was started again, since its addresses are that run's. Classes, static fields, objects, lists and Find chain work as on an IL2CPP game. A chain starts at a class's statics, which move every run, so it is written from the class: `[[{Player}+0]+F8]+98`, where `{Player}` is this run's address of Player's statics (pchost `mono statics`). The chain goes with the row to **Memory** (Open in Memory, or typed in its Address box), to **Field view** (from Memory, the object keeps the chain less the field's offset, so its fields have chains too) and to **Bookmarks**, and each reads `{Player}` again in every run. Breeze's own bookmarks cannot hold it. **Make cheat** (in Objects or Memory) starts such a chain at a **root**: a static register (from 40) that pchost fills with that class's statics in every run (`roots.txt` beside the cheat file; Add writes the class there when it is new). The code begins `C300040F` (RF = static register 40), and the Cheats tab explains it as `[[{Player}+0]+F8]+98`. Such a cheat needs `roots.txt` with it and works on pchost only (see core/pchost/README.md).
- Other roots work the same way on pchost: `{mod:UnityPlayer.dll}` is a DLL's base and `{fn:PlayerHealth::set_Health/1}` a Mono method's code, in this run. Type a chain such as `[{mod:UnityPlayer.dll}+1A2B30]+10` into Memory's Address box; Make cheat there gives the module its own register.
- The game's folder and cheat file are under `pchost_sd` next to pchost.exe, where they would be on a Switch's SD card; pchost prints the cheat file's path when it attaches.
- Quit pchost with **Ctrl+C** or by closing its window, never from the Task Manager while a watch or a breakpoint is on: the game would crash.

## Playing with cheats on an emulator or a PC game

On a Switch, Breeze and dmnt run the cheats. On an emulator or a PC game, the program Studio connects to runs them: `emuhost` for a yuzu-family emulator, `pchost` for a PC game, or the emulator itself when Breeze is built into it (the Lichii fork). Breeze's own cheat VM is in each of them, so a Switch cheat file works as it does on a Switch. Studio is only for managing the cheats; once they are on you can close it and play. Keep emuhost or pchost running, because the cheats stop when it closes.

**1. Start the game and the host.** For an emulator, turn on **Enable GDB stub** in its Debug settings, start the game, then `emuhost.exe` ([Emulators](#emulators)). For a PC game, start the game, then `pchost.exe` ([PC games](#pc-games-pchost)). Each prints its SD folder and the cheat file it looks for when it attaches.

**2. Put the cheat file where the host reads it.** It is the same path as on a Switch, under the host's SD folder:

| Host | SD folder | Cheat file |
|---|---|---|
| emuhost | the emulator's own SD card (`sdmc_directory` in its `qt-config.ini`, else `user\sdmc`); `emuhost_sd` beside emuhost.exe if it cannot find it | `<sd>\atmosphere\contents\<title id>\cheats\<build id>.txt` |
| pchost | `pchost_sd` beside pchost.exe | `pchost_sd\atmosphere\contents\<title id>\cheats\<build id>.txt` |

The easiest way is from Studio: connect, open **Cheats**, **Import .txt** the file from the PC, then **Save to SD**. You can also drop the file in with the **Files** tab, or with pchost's cheat window (**Open cheat folder**). The file is chosen by the running game's **build id**, which Studio's header shows. A game update has a new build id and needs its own file, so the cheats for 1.0.1 do not load on 1.0.2. If the list is empty, check the build id against the file's name first.

A PC game has no real title id or build id. pchost makes them from the exe (the title id starts with `FC`), so cheats for a PC game come from someone who made them on pchost, or from a Cheat Engine table (below). They are not the Switch version's cheats.

**3. Turn cheats on.** **Every cheat starts off** on these hosts, unlike dmnt on a Switch, which turns them all on. What you turn on is written to `toggles.txt` beside the cheat file, so the next run starts the same way.

- **In Studio**: the Cheats tab, double-click a cheat or press Space, as on a Switch. **Turn off all** turns everything off.
- **Without Studio** (pchost, and emuhost from 0.7): the host's **cheat window** opens by itself once the file has cheats in it, with a check box for each one. **Ctrl+Alt+C** shows or hides it from inside the game. **Always on top** keeps it above a game in a borderless window. A game in exclusive fullscreen hides every window, so use toggle keys there.
- **Pad menu** (pchost 0.9, emuhost 0.7): **Select+Start** on the controller (Minus+Plus on a Switch pad and in emuhost), held by themselves, pauses the game and shows the cheat window over it, larger and on top, driven by the controller: Up / Down move, **A** switches a cheat, **X** turns them all off, **B** goes back to the game (the window hides again). The window's **Pad menu:** button sets another combo: click it, press a button, hold the combo for two seconds. pchost and emuhost keep it in `pad_menu.txt` beside their exe.
- **pchost toggle keys**: a key per cheat, like a trainer has, with a high beep for on and a low one for off. Set them in the cheat window (click the cheat's **Toggle** cell and press the key, or **Auto keys** for F1, F2, ...) or in Studio's Cheats tab (**Toggle key...**). A pad works too: hold **Select** (Back / View on an Xbox pad, Minus on a Switch one) and press a button.
- **By hand**: edit `toggles.txt` (`[cheat name]`, then `true` on the next line). emuhost reads the cheat file and `toggles.txt` again within a second of either one changing, so this works while the game runs.

**4. Cheats that wait for a button.** A cheat with a condition key (**Condition key...**) checks the game's controller. On an emulator it is the button as the emulator maps it, from a pad or the keyboard. On pchost it is an XInput pad: Xbox A is A, LB / RB are L / R, LT / RT are ZL / ZR, and Menu / View are Plus / Minus.

**Things to know**

- **Run each cheat in only one place.** Do not also load the same cheats through the emulator's own cheat feature or the in-game cheat VM module: both read the same file and would apply every cheat twice. emuhost warns when the module ran in the last 10 minutes.
- **ASM cheats** (a hook with a code cave) need an emulator that throws away its old copy of the code: Lichii, Eglantine from Performance build 7, or Eden newer than v0.2.1. On older builds the hook is in memory but often does not run. Cheats that only change values work on any version.
- **Code-patch cheats** made by Breeze or Studio (a `C046E5E0` block at the top) put the game's own instructions back when turned off, on both hosts.
- **Code cheats for a PC game** look for the game's bytes instead of naming an address (an *AOB* cheat), because the code moves between runs and updates. Make them in the Code tab with **Make AOB hook**, or bring a Cheat Engine table's AOB injection scripts in with **Import CE table** in the Cheats tab. **Condition key...** works on them too (pchost 0.8b): the hook is in only while the buttons are held, as a trainer's hold-to-use cheat. Switch ASM cheats (ARM64) do not run on a PC game.
- A pointer cheat that starts at a **root** (`{Player}`, `{mod:UnityPlayer.dll}`) needs `roots.txt` beside the cheat file. Share the two together. It works on pchost only.
- **Quit the host with Ctrl+C** or by closing its window. Killing it from the Task Manager can leave an emulated game stopped, or crash a PC game that has a watch or a breakpoint on.

## Example: freezing the round timer in Overcooked! 2

A whole cheat, from the number on the screen to the code that counts it. Overcooked! 2 1.0.0 (build A9C2FE9E764D064E, Unity), running in the Lichii fork. The steps are the same on a Switch; there gen2 runs one watch at a time and the game only runs while Breeze is hidden.

1. **Build the maps.** Objects > **Build map**. On Overcooked! 2 it took 1.5 s and named 20,142 methods. Without it the next steps show addresses with no names.

2. **Find the number.** Search: the seconds left as a 4-byte value, let the clock move, search the new value, until a few candidates are left. Right-click one > **Watch this address**.

3. **See who touches it.** Watch > Who touches an address now lists one instruction that reads the value and one that writes it, both in `ClientRoundTimer::Update`:

   ![The watch on the seconds left](./images/studio_12_timer_watch.jpg)

   The code pane shows why this address is not the one to change: the write at M+958DB4 stores `w20`, and `w20` is the result of the two calls above it, `Mathf::Max` and `Mathf::CeilToInt`. The address only holds the number last shown.

4. **Find where the number comes from.** Objects > class `ClientRoundTimer` has three fields in a row: `m_timeLeft` +0x18 (the watched address), `m_roundTimer` +0x1C and `m_timeLimit` +0x20, both float. Right-click the watch row > **Copy instruction address**, paste it into Code > **Go**, and read up from there:

   ```
   M+958D54  bl    TimeManager::GetDeltaTime
   M+958D58  fadd  s0, s8, s0
   M+958D5C  str   s0, [x19, #0x1c]      ; m_roundTimer += the frame's time
   ...
   M+958D84  fsub  s0, s9, s8            ; m_timeLimit - m_roundTimer
   M+958D94  bl    UnityEngine.Mathf::Max
   M+958DA0  bl    UnityEngine.Mathf::CeilToInt
   M+958DB4  str   w20, [x19, #0x18]     ; m_timeLeft, for the display
   ```

   The clock is the elapsed time in `m_roundTimer`; the one instruction that moves it is the `str` at M+958D5C. To check a guess like this on the Lichii fork, right-click that line > **Breakpoint here**, then **Step** over it and watch `m_roundTimer` change (**Memory used** opens it).

5. **Look for a twin.** The function list also has `ServerRoundTimer::Update`, the timer that ends the round. It has the same three fields 8 bytes lower and the same store, at M+A36C64. A cheat that stops only the client's clock would show a frozen time and still end the round.

6. **Write the cheat.** A no-op (`D503201F`) over each store. Cheats > **New cheat**, name it, and type:

   ```
   04000000 00958D5C D503201F
   04000000 00A36C64 D503201F
   ```

   The pane under the code says what it will do before it is turned on: `main+958D5C:  nop   (there now: str s0, [x19, #0x1c])`. **Add as new**, turn it on, **Save to SD**.

7. **Give it a way back.** Turning a cheat typed by hand like this one off stops the writes; it does not put the old instructions back. (**Patch this instruction** in the Code tab makes one that does.) A second cheat does, with the words the pane showed as "there now":

   ```
   [Round timer runs again (turn Freeze off first)]
   04000000 00958D5C BD001E60
   04000000 00A36C64 BD001660
   ```

   Turn it on for a moment, then off. Left on, it rewrites the instruction on every pass, and a breakpoint or a watch break on that instruction is wiped within a frame.

Checked in this run: both instructions read back as the no-op with the cheat on and as the originals after the second cheat. The game was paused at the time, so the clock standing still in play was not watched.

## Good to know

- **A search finds nothing changed**, or a watch stays empty: Breeze is shown, so the game is stopped. Use the header's button.
- **A tab says it cannot connect** right after another was closed: it tries once more by itself; if not, open it again.
- **Objects is empty**: its status line says what is missing; **Build map** makes it.
- **"wrong code"** with the right code: another server answered. An emulator's own PC connect and a Breeze running inside that emulator are two servers with two ports and two codes; type the address as the one you want shows it, `ip:port`.
- **The Code tab's list is empty for a while**: it is reading the game's function list, once per game.
- **Export a list to a text file**: right-click in Objects, Results, Memory, Search's candidates, Pointers, Instances, a Bookmarks group or a Watch page > **Export ... to a text file**. It writes the title and the rows shown, columns lined up, to a `.txt` file you pick (`studio/views/exports` by default).
- Closing Studio leaves the game and Breeze as they are. When a break or a watch is still set, it asks first: Yes removes them, No leaves them running in the game.

## Numbers from one run

Warhammer Survivors 2.1.2 on a Switch, the game running:

| what | time |
|---|---|
| First search, `u32 == 100` (31,155 candidates) | 16 s |
| A next step | 0.6 s |
| Two targets in one pass | 46 s |
| A dump for an unknown value | 107 s |
| `DIFF` after the dump (17 million changed) | 81 s |
| Opening a class in Objects | 0.02 s |
| Code watch: arming 96,166 functions | 2.1 s |
