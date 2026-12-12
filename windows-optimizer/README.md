# winopt

A Windows optimizer in a single Go exe. It **shows every change before making it**, marks which
actions need administrator rights, and only asks for elevation (UAC) when you actually selected
something that needs it.

Actions that touch per-user settings run in the desktop user's session, even if the tool itself is
started from an elevated or remote (SSH) shell.

## Build

Requires Go 1.21+ on Windows.

```powershell
go build -trimpath -ldflags "-s -w" -o optimizer.exe .
```

Standard library only, no CGO.

## Usage

Run `optimizer.exe` with no arguments for the interactive menu, or use flags:

```
optimizer.exe --all --dry-run      # show the complete plan, change nothing
optimizer.exe --all --yes         # run everything with UAC
optimizer.exe --only floorp,unigetui,edge,store,temp
optimizer.exe --list             # list action ids
```

| Flag | Meaning |
| --- | --- |
| `--all` | select every action without prompting |
| `--only id1,id2` | run only these actions (ids from `--list`) |
| `--yes`, `-y` | skip the confirmation prompt |
| `--dry-run` | print the full plan and exit |
| `--no-elevate` | never request admin; admin-only actions are skipped |
| `--no-restart-explorer` | do not restart Explorer at the end |
| `--home <dir>` | where logs are written (default `$HOME`) |
| `--verbose` | print every command |
| `--list` | list all actions |

In the interactive menu, `*` marks recommended actions: Enter selects them, `a` selects all,
`n` selects none, or type numbers like `1,3`.

The plan is always printed before anything runs, and a log of every command and its output is
written to `<home>\logs\optimizer-<timestamp>.log`.

## Actions

- **Browser**: Floorp (recommended), LibreWolf, Thorium, Pale Moon
- **Apps**: UniGetUI (recommended), 7-Zip, VLC, Everything, PowerToys, Notepad++
- **Bloatware removal**: Microsoft Edge, Microsoft Store
- **Cleanup**: temp files, Prefetch, Delivery Optimization cache, Recycle Bin, DNS cache
- **Settings**: dark mode, telemetry off, taskbar declutter, tips/ads off, hibernation off,
  high performance power plan
- **Finishing**: restart Explorer

Installs run before removals so winget stays healthy for the whole run.

## Notes and caveats

- **Edge**: the WebView2 runtime is intentionally kept (many apps need it). Edge can be reinstalled
  with `winget install Microsoft.Edge`.
- **Microsoft Store**: removing it can break apps that rely on Store-provided frameworks. Restore it
  with `wsreset -i` or by re-registering the Appx package. Install winget apps before removing it.
- **Hibernation off** deletes `hiberfil.sys` (frees disk space) and disables Fast Startup. Restore
  with `powercfg /hibernate on`.
- **High performance plan** increases battery drain on laptops.
- **Default browser** cannot be set by scripts on Windows; set it in Settings > Apps > Default apps.
- **Restart Explorer** is only done when Explorer runs in the same session; taskbar/theme changes
  need it.
- Some actions (Edge/Store removal, temp cleanup, services, power) require admin. The tool offers to
  relaunch itself elevated; decline and it simply skips those actions.
# recommended to TURN OFF virus threat protection, it will remove the exe.
