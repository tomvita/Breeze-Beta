# Breeze: A Nintendo Switch Game Cheating Tool

Breeze is a powerful, user-friendly cheating tool for the Nintendo Switch, designed to work seamlessly with Atmosphere's CheatVM. It is a modern successor to EdiZon SE, offering an improved user interface, streamlined codebase, and advanced features for cheat creation and management.

---

## Overview

Breeze was developed to address the maintenance challenges and usability issues of EdiZon SE. It introduces significant optimizations, a more intuitive UI, and a robust feature set, making it faster and more powerful. Breeze aims to be an all-in-one tool for cheat creation and management directly on the Nintendo Switch.

### Objectives
-   **Enhanced User Interface**: Make the tool accessible to a wider audience.
-   **Streamlined Codebase**: Simplify development and future extensions.
-   **Leverage Experience**: Build on lessons from EdiZon SE for a solid foundation.
-   **Comprehensive Functionality**: Enable all cheat-related tasks within Breeze.

---

## Getting Started

### Installing and Updating

1.  **In-App Updates**: Use **Download > Check for app update**. If an update is available, **Install app update** will be enabled. To reinstall, use **Redownload** to enable the install button.
2.  **Manual Install**: Download the latest `Breeze.zip` from the [official repository](https://github.com/tomvita/Breeze-Beta/releases). Extract its contents to the root of your SD card, overwriting existing files if prompted.

### Launching Breeze

Breeze runs as a homebrew application (applet), not an overlay. You must start your game *before* launching Breeze.

-   **Standard Launch**: Navigate to the homebrew menu (hbmenu) and select Breeze.
-   **Profile Shortcut**: For faster access, go to **Settings > Profile shortcut** and enable it. Once enabled, you can launch Breeze from your game by pressing **Home -> Up -> A**.
-   **Return to Game**: To return to your game from Breeze, press **Home -> Home**.

---

## Navigating the UI

Breeze uses a dual-panel interface for efficient navigation:

-   **Left Panel (Data Panel)**: Displays selectable data such as memory addresses or cheats.
    -   Use the L-Stick or D-Pad to navigate (configurable in **Settings**).
    -   **Up/Down**: Move the cursor one step.
    -   **Left/Right**: Move the cursor 10 steps.
-   **Right Panel (Button Panel)**: Contains actionable buttons.
    -   Navigate with the unused L-Stick or D-Pad.
    -   Press **A** to activate a selected button.
    -   Assign custom shortcut keys for quick access.
-   **Touch Support**:
    -   Scroll through data by dragging your finger.
    -   Tap to select data or activate buttons.
-   **Radial Selection**:
    -   Hold **ZL** and use the **Left Stick** to quickly point to and select a button in the right panel.
    -   Buttons are mapped to stick directions for rapid access.

## Focused Actions & Customization

**Focused Actions** simplifies busy menus by showing only the actions you need. **All Actions** shows every available action.

### Switching action views

-   Press the configurable **Focused Actions key** (`L + ZR` by default) to open layout management.
-   **Switch view** is the top-left and initially selected button. Use it to switch the previous menu between Focused and All Actions.
-   The manager itself is never filtered, so all management controls remain available.
-   **Dynamic view** needs no layout: hold **ZL**, **ZR** or **ZL + ZR** to see the buttons of that shift key, and nothing to see the rest. Turn it on per menu with **Dynamic=ON/OFF** in the manager, or load the built-in **Dynamic** layout.
-   Six built-in layouts come with Breeze: **Player**, **Beginner maker**, **Advanced maker**, **Engine tools**, **All** and **Dynamic**. Breeze asks which one to start with on first run; load another at any time with **Load layout**.

### Customizing your layout

1.  Open the manager from the menu you want to change and choose **Customize actions**.
2.  The action panel expands to four columns and hides the left panel.
3.  Press `A` to include or remove an action, `-` to cut it to a stack, and `+` to paste the last cut action at the cursor.
4.  Press `B` to finish. The cursor stays at the same grid position while editing, and the manager shortcut is ignored until customization ends.

Any action can be removed. If the usual initial action is absent, selection safely starts on the lower-right page button.

Turn **Training mode** on to learn actions as you use them without clearing the existing layout or changing the current action view. **Save layout** saves the focus of every menu into the selected layout file, and **Clear focus for this menu** leaves all other menus unchanged. Built-in layouts are shown in green and cannot be overwritten; save your changes under a new name.

For a detailed guide, see the **[Focused Actions Guide](docs/focus%20mode.md)**. For the full button reference, see the **[UI Reference](docs/menu.md#focused-actions-menu)**.

---

## Features

Breeze offers a comprehensive set of tools for cheat management, memory hacking, and debugging:

-   **Cheat Code Management**:
    -   Toggle cheats on/off.
    -   Add/remove conditional key combos.
    -   Cut, paste, duplicate cheats.
    -   Collect cheats in folders.
    -   Load cheats from a database or multiple files.
-   **Cheat Code Editor**:
    -   Edit cheats directly in the app.
    -   Show cheat opcode in disassembled mode.
    -   Interactive opcode assembly with **Assemble GUI**.
    -   Highlight any line with an error in the Assemble GUI for quick fixing.
    -   Tandem scrolling in the Assemble GUI to keep code and data in sync.
    -   Show ASM cheats in ARM assembly instruction.
    -   Directly edit ARM assembly instruction.
    -   Shortcuts to facilitate cheat code composition.
-   **Memory Tools**:
    -   Search, edit, and freeze memory values.
    -   Bookmark memory locations with static offsets (main/heap).
    -   Search for pointer chains.
    -   Bookmark memory locations with pointer chains.
    -   Create cheats from bookmarks and vice-versa.
    -   Memory explorer to view memory and navigate pointer chains.
-   **Advanced Debugging**:
    -   Set memory breakpoints to track instructions accessing specific addresses.
    -   Monitor instructions for memory access patterns.
    -   Capture caller, register state, and memory target information.
    -   Support parallel use of external debuggers like IDA Pro for instruction tracing.
    -   For a comprehensive guide on hardware watchpoint tracing and overlay integration, see the **[Break and Trace Guide (break and trace.md)](docs/break%20and%20trace.md)**.
-   **Advanced ASM Workflow**:
    -   **Extract ASM**: Extract assembly code from existing cheats for analysis and modification.
    -   **Cheat composer** (ASM Composer before beta127.00): A dedicated IDE for writing and editing assembly, with templates for common hacks.
    -   **Easy Hack Automation**: Automatically generate common `LDR`/`STR` based cheats.
-   **Auto-Update**:
    -   Automatically update the app and cheat database.
-   **Consistent UI**:
    -   Intuitive navigation with full touch support.

---

## Cheat Management

### Loading Cheats

Breeze supports multiple methods to load cheats:

1.  **Cheat URL List**: Breeze searches a list of URLs in a fixed order to find cheats if none are loaded. The process stops when a cheat is found. Pressing **Get Cheat from url list** in the download menu cycles through the URLs.
2.  **Cheat Database**: Breeze can use a local cheat database, which it will load automatically on launch if no cheats are active. To get the database, use the in-app downloader: **Download > Check for cheat database update > Install Cheat database update**. Alternatively, download `titles.zip` from the [NXCheatCode repository](https://github.com/tomvita/NXCheatCode/releases/latest) and place it in `sdmc:/switch/breeze/cheats/`.
3.  **Manual Cheat Files**:
    -   **Atmosphere Path**: `sdmc:/atmosphere/contents/{titleid}/cheats/{buildid}.txt` (auto-loaded by CheatVM).
    -   **Breeze Path**: `sdmc:/switch/breeze/cheats/{titleid or title name}/{buildid}.txt` (load via **Load Cheats from File**).
    -   **Custom Path**: Place any cheat file in the game's folder, `sdmc:/switch/breeze/cheats/{titleid or title name}/`, and load via **More > any cheats from Breeze's Game directory**.

### Combining and Customizing Cheats

-   **Combining Files**: Load one cheat file, then use **More > Choose individual cheats from Breeze's Game directory** to add more cheats from other files. Remember to save.
-   **Editing Cheats**:
    -   Edit cheat names or values via **Edit Cheat**.
    -   Modify conditional keys with **Add/Remove Conditional Key**.
    -   Convert moon jumps to hovers by duplicating cheats and adjusting values (e.g., reduce `f32` values).
    -   Edit cheat value directly using buttons for common formats (u32, f32, f64).
    -   Edit cheat multipliers.
-   **Saving Changes**:
    -   **"Write Cheat to atm"**: Saves changes to the file used by Atmosphere's cheatVM.
    -   **"Write Cheat to file"**: Saves changes to Breeze's cheat directory. These cheats must be loaded manually.

### Build ID (BID) and Compatibility

-   **What is BID?**: A hash of the game code ensuring cheat compatibility. The cheatVM will only load cheats if the BID matches the running game.
-   **Checking BID**: Use **Game Information** to view the BID of the running game.
-   **Using Mismatched BIDs**: It is risky to use cheats for a different BID. It may work if the game versions are similar, but it can also lead to crashes or save data corruption. Always back up saves before trying. Load mismatched cheats via **More > any cheats from Breeze's Game directory** (no BID check).

---

## How Cheats Work

### CheatVM Operation

The CheatVM runs at a fixed frequency, performing these steps:
1.  Clears the 16 cheat registers.
2.  Assembles the opcodes to be executed, starting with the master code, followed by any enabled cheat sections.
3.  Executes the assembled opcodes.

For more details, see the [Atmosphere CheatVM Documentation](https://github.com/Atmosphere-NX/Atmosphere/blob/master/docs/features/cheats.md).

### Cheat Code File Syntax

-   `{}` or `[]` create labels.
-   `{}`: Marks the start of the **master code**, which is always executed. It is commonly used to set up ASM code caves or register content for other cheats.
-   `[]`: Marks the start of an **optional cheat**, which can be toggled on or off.
-   Only 8-digit hex opcodes are allowed outside of labels.

### Memory Hacking vs. ASM Hacking

Both approaches modify game memory, but their method and reliability differ significantly:

-   **Memory Hack (Direct Write)**: The CheatVM writes a value to a memory address at a fixed, periodic interval. This process is unconditional and does not depend on in-game events. The effectiveness of this method is highly dependent on timing and the cheat's purpose. For a critical cheat (e.g., "do not die"), the write must be persistent enough to always counteract the game's logic. For a less critical cheat (e.g., "gain health"), it only needs to succeed intermittently to be effective.

-   **ASM Hack (Code Modification)**: The CheatVM applies a one-time patch to the game's executable code. The cheat does not run periodically; instead, the patched code activates only when the game itself executes it. This means the memory modification is triggered by a specific in-game event (e.g., opening a menu, picking up gold, taking damage). This synchronization with the game's logic makes ASM hacks far more precise and reliable than direct writes.
    -   **Potential Pitfalls**: While powerful, ASM hacking has its own challenges. Finding the right code to hook can be difficult. For example, a hook for updating the health bar might only be active when the health bar is visible on screen. A hook for "take damage" might only trigger under specific damage conditions. Furthermore, there is a risk of hooking code that is later overwritten by another part of the game, rendering the cheat ineffective.

---

## Memory Search

### Key Principles

1.  **Static Memory Locations**: Some game data remains at fixed addresses for a short time (e.g., during a game mode).
2.  **Game State Dependency**: Memory addresses may change during transitions (e.g., loading screens). Searches must occur within the valid state window.
3.  **Data Types**: Common types are `u8`, `u16`, `u32`, `f32`, `f64`, `pointer`. Search in the order of `u32`, `f32`, `f64`, then `u16`, `u8` for best results.

### Search Strategies

-   **Known Value Search**: Search for visible values (e.g., health, gold) with guessed data types.
-   **Fuzzy Search**: Use ranges (e.g., `3 to 300` for a three-heart health bar).
-   **Unknown Value Search**: Dump memory and compare changes to narrow down candidates. Use search modes like `++` (increased), `--` (decreased), `SAME` (unchanged), or `DIFF` (changed).

### Search Modes

| Mode      | Description                      |
|-----------|----------------------------------|
| `==`      | Equal to value                   |
| `==*A`    | Equal to value in u32, f32, f64  |
| `==**A`   | Same as `==*A`, but f32 and f64 may be up to 1 away |
| `!=`      | Not equal to value               |
| `>`       | Greater than value               |
| `<`       | Less than value                  |
| `>=`      | Greater or equal to value        |
| `<=`      | Less or equal to value           |
| `[A..B]`  | Inclusive range                  |
| `<A..B>`  | Exclusive range                  |
| `++`      | Value increased                  |
| `--`      | Value decreased                  |
| `DIFF`    | Value changed                    |
| `SAME`    | Value unchanged                  |

---

## Breeze Search Manager

### Workflow and File Management

Breeze uses a file-based search system. Each search or diff creates a new file (e.g., `File 1`, `File 1(00)`), storing address-value pairs and a screenshot. This allows you to track changes across multiple game states.

-   **Dump File**: A dump of the RW memory accessible to the game. It needs to be converted into a candidate file.
-   **Candidate File**: Stores address-value pairs and screenshots.

**Search Process Example (starting with a search):**
1.  **Search**: (Game State A) Candidates meeting the search condition go into **File 1**.
2.  **Play**: Transition to Game State B.
3.  **Search**: Compare candidates from **File 1** to current memory (State B). Create **File 1(00)**.

**Search Process Example (starting with a dump):**
1.  **Dump**: Capture full memory (Game State A) into **File 1** (dump file).
2.  **Play**: Transition to Game State B.
3.  **Search**: Compare **File 1** (State A dump) to current memory (State B), saving results in **File 1(00)** (candidate file with State A values).

---

## Game Hacking Techniques

### ASLR and Dynamic Memory

-   **Address Space Layout Randomization (ASLR)**: Memory addresses vary between game sessions.
-   **Solutions**:
    -   Use static offsets from `main` or `heap`.
    -   Employ pointer chains or ASM hacks for dynamic addresses.

### Pointer Chains

-   A series of offsets starting from a base address (e.g., `main`) leading to the target memory.
-   Validity depends on game state; test across sessions to ensure reliability.

### ASM Hacks

-   Modify game code to write desired values.
-   The change stays in the game's code until the game is restarted or the original instruction is put back. In Breeze, turning such a cheat off takes two presses: after the first its row is green and the change is still in the game, the second puts the original back. With other cheat managers you need an "off" code.
-   Use the **Cheat composer** (Edit Cheat) to build hacks efficiently.

---

## Enhanced ASM Workflow

Breeze now includes a powerful, streamlined workflow for creating and editing assembly-based cheats, making advanced cheat development more accessible than ever.

### Creating ASM cheat from identified game code
1. Add from **ASM Explorer** using `Add to Cheat` button.
2. Compose cheats with various templates to ease the cheat making process.
3. **Easy Template**: For simple `ld` (load) or `st` (store) based cheats, the **"Easy Template"** option will automatically generate a complete hack for you. It supports all variants of these instructions.
4. **Dynamic Modules Support**: When game code resides in a dynamic module, Breeze automatically generates **master code** using the `R1` register. The `R1` register stores the offset (Main + R1 = module Main), allowing cheats to remain stable across game reloads.

### Extracting and Editing ASM

1.  **Extract ASM**: In the **Advance Cheat Menu**, select a cheat and use the **"Extract ASM"** button (found in the **Edit Cheat Menu**) to decompile it into a human-readable assembly file (`_extract.txt`). This automatically generates labels for memory addresses, making the code easy to relocate.
2.  **Load into Composer**: Open the **Cheat composer** and use the **"Load extract"** button to open the `_extract.txt` file. The composer provides an IDE-like environment for editing the assembly. If there isn't an existing asm file **Extract ASM** would load it automatically. 
3.  **Re-assemble**: Once your edits are complete, you can re-assemble the code back into a cheat using the **"Add ASM"** button in the **Edit Cheat Menu**.

### Type 0 Code Management

For better readability and management of `type 0` codes, the **Edit Cheat Menu** now includes:
-   **type0 expand**: Sorts codes by address and expands them to width 4 for better ASM visibility.
-   **type0 condense**: Sorts codes by address and condenses codes to width 8 for a more compact representation.

---
 
 ## Advanced Techniques
 
 ### Memory Breakpoints and Watches (Gen2 Menu)

1.  In the memory explorer, point to an address and press **SetBreakPoint**.
2.  In the Gen2 menu, use **Gen2Attach** then **Execute Watch**.
3.  Play the game to trigger memory access.
4.  Return to Breeze and use **Gen2Detach**.
5.  Examine the captured list of code that accessed the memory.

### Array of Bytes (AOB) Scanning

AOB scanning helps find code that has shifted after a game update.
-   **Make AOB**: Creates a file with an AOB pattern for every ASM cheat it can.
-   **AOB 2 cheat**: Searches for the pattern of one file you choose and makes a cheat from where it is found.
-   **Load AOB**: Does the same for every `.aob` file in the game's folder. You can edit a file to remove lines that are likely to have changed.

### ASM Explorer

For Unity IL2CPP games, **IL2CPP map** (`Y + ZR`) builds function names directly
from live class data. This enables Function Up and
Function Down without `dump.cs`. A class's Field View also provides **Methods**
(`R + ZR`) to browse live method addresses and signatures. See the
[Runtime IL2CPP Metadata guide](docs/il2cpp_runtime_metadata.md).

-   **From a cheat**: Use the "Jump to ASM" button.
-   **From memory explorer**: Use the "ASM explorer" button.

---

## Settings

-   **Sysmodule manager**: Manage optional immediate and boot-time sysmodules. On means currently loaded and running; restart-required changes take effect after reboot. See the [Sysmodule Guide](docs/sysmodules.md).
-   **Profile shortcut**: `1` makes the HOME Menu Profile icon launch Breeze; `0` restores the normal Profile screen.
-   **Combo keys**: Set the maximum number of keys for a hotkey combo.
-   **Use titleid**: Use title IDs instead of title names for cheat folders.
-   **Use starfield as background**: Toggle the starfield background.
-   **Install / Reinstall gen2 fork**: Install the gen2 fork for gen2 features, or update it to the version bundled with Breeze. **Uninstall gen2 fork** removes it.
-   **HOME daemon**, **Home toggle**, **Overlay pauses game**, **Breeze first**: Let HOME switch between Breeze and the game, and show Breeze on top of the running game. See [HOME Toggle and Overlay Mode](docs/home%20toggle%20and%20overlay.md).
-   **PC connect**: Let a PC on the same network see and drive Breeze. The label shows the address and code to use. See the [Breeze PC App Guide](docs/pc%20connect%20app.md).
-   **Backup / Restore custom shortcuts**: Save all custom shortcuts to `/switch/Breeze/custom_shortcuts.dat` and load them back.
-   **Reset general settings**: Reset general settings while keeping custom shortcuts and focus layouts.
-   **Use Dpad for Left panel item select**: Switch between D-pad and L-stick for the left panel.
-   **Search Code Segment**: Include the code segment in searches.
-   **Search Main only**: Limit searches to the `main` memory region.
-   **VisibleOnly**: If enabled, shortcuts only work for visible buttons.
-   **Prerelease updates**: Allow update checks to offer prerelease Breeze builds.
-   **Use alt color**: Replace normal light text with RGB values from `/switch/Breeze/alt_color.ini`; light theme keeps black text for readability.

## In-app keyboard

Breeze's own keyboard opens whenever a value, a label or a name is needed.

| Key | Action |
|---|---|
| ZL + L / ZL + R | Change the format (HEX, DEC, FLT, STR, WSTR) or the layout |
| ZL + Y | Copy the word at the cursor |
| ZL + B | Cut the word at the cursor |
| ZL + X | Paste the newest entry; press again at once for the next older one |
| Minus | Undo, up to 50 steps |
| Right stick click | Clear the line |
| B, L, R held | Repeat |

Copies go onto one **copy stack** shared by all of Breeze: 20 entries, newest first, kept in `/switch/Breeze/clipboard.txt` so it survives a restart. In the Memory Explorer, **Copy** pushes the copied values and **Copy address** pushes the cursor's address, so an address or a value can be pasted into any keyboard.

## Leaving and restarting Breeze

-   **hbmenu** on the Main Menu (`ZR + B`) leaves Breeze. Plain `B` on the Main Menu does nothing, so pressing B once too often on the way back up does not close Breeze.
-   **Restart Breeze** in the Focused Actions manager (`L + ZR`, then `ZR + B`) restarts Breeze in place.
-   With the HOME daemon installed, HOME switches between Breeze and the game.

## In-application help

Hold **ZR**, then press **A** to open context-sensitive help. Use X for the selected action's explanation. The overlay blocks underlying input and restores its per-menu state after restart. See the [Context-Sensitive Help Guide](docs/help%20system.md).

---

## Data Types

| Type      | Description                     |
|-----------|---------------------------------|
| `u8`      | Unsigned 8-bit integer         |
| `s8`      | Signed 8-bit integer           |
| `u16`     | Unsigned 16-bit integer        |
| `s16`     | Signed 16-bit integer          |
| `u32`     | Unsigned 32-bit integer        |
| `s32`     | Signed 32-bit integer          |
| `u64`     | Unsigned 64-bit integer        |
| `s64`     | Signed 64-bit integer          |
| `flt`     | Single-precision float (f32)   |
| `dbl`     | Double-precision float (f64)   |
| `pointer` | Memory address pointer         |

---

## Acknowledgments

Breeze builds on the UI framework from Daybreak and incorporates lessons from EdiZon SE. Special thanks to Werwolv, the Atmosphere team, and the broader hacking community for their support and inspiration.

---

## Disclaimer

Using cheats can be risky and may lead to unexpected behavior, including game crashes or save data corruption. Always back up your save data before using cheats. The developers of Breeze are not responsible for any damage caused by the use of this tool.

---

## Further Resources

-   [UI Reference](docs/menu.md): every menu and button.
-   [Code Caves and ASM Cheats](docs/code%20caves.md), [Rebase](docs/rebase.md), [AOB Guide](docs/aob.md)
-   [Unity Guide](docs/UnityGuide.md), [Unreal Support Guide](docs/unreal.md), [Lua Tools](docs/lua.md)
-   [HOME Toggle and Overlay Mode](docs/home%20toggle%20and%20overlay.md), [Breeze PC App Guide](docs/pc%20connect%20app.md), [Save Snapshots and Game Files](docs/save%20snapshots%20and%20game%20files.md)
-   [Breeze Wiki](https://github.com/tomvita/Breeze-Beta/wiki)
-   [Breeze Repository](https://github.com/tomvita/Breeze-Beta)
-   [NXCheatCode Repository](https://github.com/tomvita/NXCheatCode)
-   [CheatVM Documentation](https://github.com/Atmosphere-NX/Atmosphere/blob/master/docs/features/cheats.md)
