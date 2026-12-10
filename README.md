<img width="1826" height="444" alt="Kingdom Comenshot 2026 12 09 - 19 07 17 21 (1)" src="https://github.com/user-attachments/assets/5ae8f126-8bd6-4d18-9c5c-6d0c2fd2abdf" />

Keeps the camera in first person during NPC dialogue, with a small set of dialogue-only camera controls. This is for the original KCD (2018), not KCD2.

The hooks are found at runtime rather than at fixed offsets, so the same files are intended to work on the current Steam, Epic and GOG builds. If a game update moves something that can't be resolved, only the affected feature is skipped, and the log says why.

Note: Only Steam version has been tested so far!

## Features

- **First-person dialogue.** Switches to first person when a regular NPC conversation starts and back when it ends.
- **Dialogue FOV offset.** Hold the numpad keys while talking to change the FOV. The value is saved.
- **Letter box toggle.** Hides the black bars during dialogue. Works live, no reload needed.
- **DoF suppression.** Removes the dialogue depth-of-field blur.
- **Barber exception.** Haircut and shave keep the vanilla camera. The mod stays out of the way for the whole service.
- **No side effects elsewhere.** Authored cutscenes and the inventory screen are left as they are.

## Install

1. Copy `version.dll`, `TrueFP_Dialogue.mods` and `TrueFP_Dialogue Folder` into Kingdom Come Deliverance\Bin\Win64\`.
2. Launch the game. log is created in `Bin\Win64\TrueFP_Dialogue\`.

`version.dll` is a proxy. It loads the real system DLL, then loads every `*.mods` file next to the game executable. Because there can only be one `version.dll`, it won't get along with another mod that ships its own.

To uninstall, delete both files. Your saves are untouched.

## Config

`Bin\Win64\TrueFP_Dialogue\TrueFP_Dialogue.ini`. The file is re-read when you save it; no restart needed.

| Key | Default | Range / notes |
| --- | --- | --- |
| `dialogue_fov_deg` | `0` | -40 to 40, whole degrees |
| `fov_step_deg` | `1` | 1 to 3, whole degrees per step; holding repeats after 120 ms, then every 25 ms |
| `fov_blend_time` | `0.10` | 0.05 to 1.00, seconds the game spends easing to a new FOV; lower is snappier |
| `no_letter_box` | `1` | `1` hides the bars, `0` shows them |

Hotkeys are Windows virtual-key codes written in hex:

| Key | Default | Action |
| --- | --- | --- |
| `increase_dialogue_fov_key` | `0x6B` | Numpad `+` |
| `decrease_dialogue_fov_key` | `0x6D` | Numpad `-` |
| `reset_dialogue_fov_key` | `0x6A` | Numpad `*` |
| `toggle_letter_box_key` | `0x6F` | Numpad `/` |

A full list of key codes is here: https://learn.microsoft.com/en-us/windows/win32/inputdev/virtual-key-codes

## Building

You need Visual Studio 2026 with the v145 toolset and an x64 Windows SDK. Open `TrueFPDialogue.slnx`, build Release x64:

The output is in `build\Release\x64\`.

## How the addresses are found

Each hook site is matched by a byte pattern that has to be unique in the executable sections of `WHGame.dll`. Where a pattern alone isn't enough, the address is derived from the surrounding code:

- RIP-relative loads for globals such as the cutscene guard and `cl_fov` provider
- the branch displacement for the dialogue commit branch
- the Lua registration block for the barber Create/Destroy functions
- RTTI names for the three camera vtables

Code caves are checked for `0xCC` padding before anything is written. If the expected cave is no longer clean, a clean run is located and reserved so two features can't share it.

If a pattern doesn't match exactly once, that feature is skipped and the reason goes in the log. Nothing is patched on a guess.


