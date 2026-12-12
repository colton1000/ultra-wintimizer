// winopt - a Windows optimizer that previews every change before making it.
//
// It installs a lightweight browser and UniGetUI, removes Microsoft Edge and
// the Microsoft Store, cleans temp/prefetch/update caches, and changes a few
// settings. Actions that need administrator rights are marked as such and the
// tool offers to relaunch itself elevated.
//
// Windows-only, standard library only.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// ---------------------------------------------------------------------------
// Windows API
// ---------------------------------------------------------------------------

var (
	modkernel32 = syscall.NewLazyDLL("kernel32.dll")
	modshell32  = syscall.NewLazyDLL("shell32.dll")
	modwtsapi32 = syscall.NewLazyDLL("wtsapi32.dll")

	procIsUserAnAdmin   = modshell32.NewProc("IsUserAnAdmin")
	procShellExecuteExW = modshell32.NewProc("ShellExecuteExW")

	procWTSEnumerate    = modwtsapi32.NewProc("WTSEnumerateSessionsW")
	procWTSQuery        = modwtsapi32.NewProc("WTSQuerySessionInformationW")
	procWTSFree         = modwtsapi32.NewProc("WTSFreeMemory")
	procCreateSnap      = modkernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32First  = modkernel32.NewProc("Process32FirstW")
	procProcess32Next   = modkernel32.NewProc("Process32NextW")
	procProcessIdToSess = modkernel32.NewProc("ProcessIdToSessionId")
	procGetCurrentPID   = modkernel32.NewProc("GetCurrentProcessId")
	procCloseHandle     = modkernel32.NewProc("CloseHandle")
	procWaitForSingle   = modkernel32.NewProc("WaitForSingleObject")
	procGetExitCode     = modkernel32.NewProc("GetExitCodeProcess")
)

const (
	wtsActive      = 0
	wtsUserName    = 5
	th32csSnapProc = 2
	seeMaskNoClose = 0x00000040
	swShowNormal   = 1
	infinite       = 0xFFFFFFFF
)

type wtsSessionInfo struct {
	SessionID      uint32
	_              uint32
	WinStationName *uint16
	State          uint32
	_              uint32
}

type processEntry32 struct {
	Size            uint32
	CntUsage        uint32
	ProcessID       uint32
	DefaultHeapID   uintptr
	ModuleID        uint32
	CntThreads      uint32
	ParentProcessID uint32
	PriClassBase    int32
	Flags           uint32
	ExeFile         [260]uint16
}

type shellExecuteInfo struct {
	CbSize       uint32
	FMask        uint32
	Hwnd         uintptr
	LpVerb       *uint16
	LpFile       *uint16
	LpParameters *uint16
	LpDirectory  *uint16
	NShow        int32
	HInstApp     uintptr
	LpIDList     uintptr
	LpClass      *uint16
	HkeyClass    uintptr
	DwHotKey     uint32
	HIcon        uintptr
	HProcess     uintptr
}

func isAdmin() bool {
	r, _, _ := procIsUserAnAdmin.Call()
	return r != 0
}

func utf16PtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	s := unsafe.Slice(p, 1024)
	for i, v := range s {
		if v == 0 {
			return syscall.UTF16ToString(s[:i])
		}
	}
	return ""
}

// activeUsername returns the user logged on to the interactive desktop
// session (not necessarily the user running this process, e.g. over SSH).
func activeUsername() string {
	var count uint32
	var sessions *wtsSessionInfo
	r, _, _ := procWTSEnumerate.Call(0, 0, 1,
		uintptr(unsafe.Pointer(&sessions)), uintptr(unsafe.Pointer(&count)))
	if r == 0 || sessions == nil {
		return ""
	}
	defer procWTSFree.Call(uintptr(unsafe.Pointer(sessions)))

	list := unsafe.Slice(sessions, count)
	for _, s := range list {
		if s.State != wtsActive {
			continue
		}
		var buf *uint16
		var n uint32
		ok, _, _ := procWTSQuery.Call(0, uintptr(s.SessionID), wtsUserName,
			uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
		if ok == 0 || buf == nil {
			continue
		}
		name := utf16PtrToString(buf)
		procWTSFree.Call(uintptr(unsafe.Pointer(buf)))
		if name != "" {
			return name
		}
	}
	return ""
}

func currentSessionID() (uint32, bool) {
	var sid uint32
	pid, _, _ := procGetCurrentPID.Call()
	ok, _, _ := procProcessIdToSess.Call(pid, uintptr(unsafe.Pointer(&sid)))
	return sid, ok != 0
}

// processSessionID finds a process by name and returns its session id.
func processSessionID(name string) (uint32, bool) {
	h, _, _ := procCreateSnap.Call(th32csSnapProc, 0)
	if h == ^uintptr(0) {
		return 0, false
	}
	defer procCloseHandle.Call(h)

	var pe processEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	r, _, _ := procProcess32First.Call(h, uintptr(unsafe.Pointer(&pe)))
	for r != 0 {
		if strings.EqualFold(syscall.UTF16ToString(pe.ExeFile[:]), name) {
			var sid uint32
			ok, _, _ := procProcessIdToSess.Call(uintptr(pe.ProcessID), uintptr(unsafe.Pointer(&sid)))
			if ok != 0 {
				return sid, true
			}
		}
		r, _, _ = procProcess32Next.Call(h, uintptr(unsafe.Pointer(&pe)))
	}
	return 0, false
}

// hasExplorerInSession reports whether Explorer runs in this process's
// session (i.e. we are on an interactive desktop, not a remote/SSH session).
func hasExplorerInSession() bool {
	explorerSid, ok := processSessionID("explorer.exe")
	if !ok {
		return false
	}
	cur, ok := currentSessionID()
	return ok && explorerSid == cur
}

func quoteArgs(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = syscall.EscapeArg(a)
	}
	return strings.Join(quoted, " ")
}

// shellExecuteRunAs starts file with the "runas" verb (UAC), waits for it and
// returns its exit code.
func shellExecuteRunAs(file, params string) (int, error) {
	verb, _ := syscall.UTF16PtrFromString("runas")
	filep, _ := syscall.UTF16PtrFromString(file)
	paramsp, _ := syscall.UTF16PtrFromString(params)

	var sei shellExecuteInfo
	sei.CbSize = uint32(unsafe.Sizeof(sei))
	sei.FMask = seeMaskNoClose
	sei.LpVerb = verb
	sei.LpFile = filep
	sei.LpParameters = paramsp
	sei.NShow = swShowNormal

	r, _, err := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
	if r == 0 {
		return 1, fmt.Errorf("could not start elevated process: %v", err)
	}
	if sei.HProcess == 0 {
		return 0, nil
	}
	defer procCloseHandle.Call(sei.HProcess)
	procWaitForSingle.Call(sei.HProcess, infinite)
	var code uint32
	procGetExitCode.Call(sei.HProcess, uintptr(unsafe.Pointer(&code)))
	return int(code), nil
}

// ---------------------------------------------------------------------------
// Options and shared state
// ---------------------------------------------------------------------------

type options struct {
	all               bool
	only              []string
	yes               bool
	dryRun            bool
	noElevate         bool
	noRestartExplorer bool
	home              string
	verbose           bool
	list              bool
}

func parseFlags() options {
	var o options
	var only string
	flag.BoolVar(&o.all, "all", false, "select every action without prompting")
	flag.StringVar(&only, "only", "", "run only these action ids, comma separated (see --list)")
	flag.BoolVar(&o.yes, "yes", false, "skip the confirmation prompt")
	flag.BoolVar(&o.yes, "y", false, "alias for --yes")
	flag.BoolVar(&o.dryRun, "dry-run", false, "show the full plan and exit without changing anything")
	flag.BoolVar(&o.noElevate, "no-elevate", false, "never request administrator rights")
	flag.BoolVar(&o.noRestartExplorer, "no-restart-explorer", false, "do not restart Explorer at the end")
	flag.StringVar(&o.home, "home", "", "state directory for logs (default: $HOME or a temp folder)")
	flag.BoolVar(&o.verbose, "verbose", false, "print every command before running it")
	flag.BoolVar(&o.list, "list", false, "list all actions and exit")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "winopt - Windows optimizer with a preview of every change")
		fmt.Fprintln(flag.CommandLine.Output(), "\nUsage: winopt [flags]")
		fmt.Fprintln(flag.CommandLine.Output(), "\nFlags:")
		flag.PrintDefaults()
		fmt.Fprintln(flag.CommandLine.Output(), "\nRun without flags for the interactive menu, or use --all --yes for defaults.")
	}
	flag.Parse()
	if only != "" {
		for _, id := range strings.Split(only, ",") {
			if id = strings.TrimSpace(id); id != "" {
				o.only = append(o.only, id)
			}
		}
	}
	return o
}

func resolveHome(flagValue string) string {
	home := flagValue
	if home == "" {
		home = os.Getenv("HOME")
	}
	if home == "" {
		if up := os.Getenv("USERPROFILE"); up != "" {
			home = filepath.Join(up, "AppData", "Local", "Temp", "opencode", "winopt")
		} else {
			home = filepath.Join(os.TempDir(), "winopt")
		}
	}
	return home
}

type runState struct {
	homeDir        string
	tempDir        string
	logDir         string
	isAdmin        bool
	shellUser      string // interactive desktop user, if any
	shellInSession bool   // Explorer runs in our session (true desktop context)
	log            io.Writer
	logPath        string
}

func newState(o *options) *runState {
	home := resolveHome(o.home)
	st := &runState{
		homeDir:        home,
		tempDir:        filepath.Join(home, "temp"),
		logDir:         filepath.Join(home, "logs"),
		isAdmin:        isAdmin(),
		shellUser:      activeUsername(),
		shellInSession: hasExplorerInSession(),
	}
	os.MkdirAll(st.tempDir, 0o755)
	os.MkdirAll(st.logDir, 0o755)
	st.log = io.Discard
	logPath := filepath.Join(st.logDir, "optimizer-"+time.Now().Format("20060102-150405")+".log")
	if f, err := os.Create(logPath); err == nil {
		st.log = f
		st.logPath = logPath
	}
	return st
}

func (st *runState) logf(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	fmt.Println(line)
	fmt.Fprintln(st.log, line)
}

// run executes a program, streaming its output to the console and the log.
func (st *runState) run(name string, args ...string) error {
	_, err := st.runCapture(name, args...)
	return err
}

func (st *runState) runCapture(name string, args ...string) (string, error) {
	st.logf("> %s %s", name, strings.Join(args, " "))
	cmd := exec.Command(name, args...)
	var buf bytes.Buffer
	w := io.MultiWriter(os.Stdout, st.log, &buf)
	cmd.Stdout = w
	cmd.Stderr = w
	err := cmd.Run()
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			st.logf("  (%s is not available on this PC)", name)
		} else {
			st.logf("  (command exited with: %v)", err)
		}
	}
	return buf.String(), err
}

func (st *runState) ps(script string) error {
	return st.run("powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script)
}

func (st *runState) wingetInstall(id string) error {
	out, err := st.runCapture("winget.exe", "install", "--id", id, "-e",
		"--accept-source-agreements", "--accept-package-agreements", "--disable-interactivity")
	if err != nil {
		low := strings.ToLower(out)
		if strings.Contains(low, "already installed") || strings.Contains(low, "no applicable upgrade") {
			return nil
		}
	}
	return err
}

func (st *runState) wingetUninstall(id string) error {
	out, err := st.runCapture("winget.exe", "uninstall", "--id", id, "-e", "--silent",
		"--accept-source-agreements", "--disable-interactivity")
	if err != nil {
		low := strings.ToLower(out)
		if strings.Contains(low, "no installed package") || strings.Contains(low, "not installed") ||
			strings.Contains(low, "no package found") {
			st.logf("  %s is not installed; skipping", id)
			return nil
		}
	}
	return err
}

// psQuote returns s safe to embed in a single-quoted PowerShell string.
func psQuote(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}

// userScript runs a PowerShell script in the interactive desktop user's
// session (so HKCU changes and per-user app removals hit the right user), even
// when this tool runs remotely or elevated. Falls back to the current session
// when no desktop user is detected.
func (st *runState) userScript(script string) error {
	if st.shellUser == "" || strings.EqualFold(os.Getenv("USERNAME"), st.shellUser) {
		// We already are (or share the hive of) the desktop user; HKCU and
		// per-user app removals apply directly.
		return st.ps(script)
	}

	ts := time.Now().UnixNano()
	base := filepath.Join(st.tempDir, fmt.Sprintf("user_%d", ts))
	scriptPath := base + ".ps1"
	outPath := base + ".log"
	donePath := base + ".done"

	wrapper := fmt.Sprintf(`$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
try {
& {
%s
} *> '%s'
} finally {
'DONE' | Out-File -FilePath '%s' -Encoding ascii
Remove-Item -LiteralPath '%s' -Force -ErrorAction SilentlyContinue
}
`, script, psQuote(outPath), psQuote(donePath), psQuote(scriptPath))

	if err := os.WriteFile(scriptPath, []byte(wrapper), 0o644); err != nil {
		return err
	}
	taskName := fmt.Sprintf("WinOptUser%d", ts)
	cmdline := fmt.Sprintf(`powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%s"`, scriptPath)

	st.logf("  Scheduling a one-time task for desktop user %q...", st.shellUser)
	if err := st.run("schtasks.exe", "/create", "/tn", taskName, "/tr", cmdline,
		"/sc", "once", "/st", "00:00", "/ru", st.shellUser, "/rl", "limited", "/it", "/f"); err != nil {
		return fmt.Errorf("could not create user-session task: %w", err)
	}
	defer st.run("schtasks.exe", "/delete", "/tn", taskName, "/f")
	if err := st.run("schtasks.exe", "/run", "/tn", taskName); err != nil {
		return err
	}

	done := false
	deadline := time.Now().Add(120 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(donePath); err == nil {
			done = true
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if data, err := os.ReadFile(outPath); err == nil {
		if text := strings.TrimRight(string(data), "\r\n"); text != "" {
			st.logf("  [desktop session output]\n%s", text)
		}
	}
	os.Remove(outPath)
	os.Remove(donePath)
	os.Remove(scriptPath)
	if !done {
		return fmt.Errorf("timed out waiting for the desktop-session task")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

type action struct {
	id          string
	category    string
	title       string
	admin       bool
	recommended bool
	describe    func(o *options, st *runState) string
	run         func(o *options, st *runState) error
}

type category struct {
	id    string
	title string
}

var categories = []category{
	{"browser", "Lightweight browser"},
	{"install", "Package manager and optional apps"},
	{"bloat", "Remove built-in bloatware"},
	{"cleanup", "Disk cleanup"},
	{"settings", "Windows settings"},
	{"final", "Finishing touches"},
}

func allActions() []*action {
	const defaultBrowserNote = "Tip: Windows blocks scripts from changing the default browser; pick it in Settings > Apps > Default apps after install."

	browser := func(id, name, wingetID string, recommended bool) *action {
		return &action{
			id: id, category: "browser", title: "Install " + name, admin: true, recommended: recommended,
			describe: func(o *options, st *runState) string {
				return fmt.Sprintf("Installs %s with winget.\nCommand: winget install --id %s -e --accept-source-agreements --accept-package-agreements --disable-interactivity\n%s", name, wingetID, defaultBrowserNote)
			},
			run: func(o *options, st *runState) error { return st.wingetInstall(wingetID) },
		}
	}
	app := func(id, name, wingetID string, recommended bool) *action {
		return &action{
			id: id, category: "install", title: "Install " + name, admin: true, recommended: recommended,
			describe: func(o *options, st *runState) string {
				return fmt.Sprintf("Installs %s with winget.\nCommand: winget install --id %s -e --accept-source-agreements --accept-package-agreements --disable-interactivity", name, wingetID)
			},
			run: func(o *options, st *runState) error { return st.wingetInstall(wingetID) },
		}
	}

	return []*action{
		browser("floorp", "Floorp (lightweight Firefox-based browser)", "Ablaze.Floorp", true),
		browser("librewolf", "LibreWolf (privacy-focused Firefox-based browser)", "LibreWolf.LibreWolf", false),
		browser("thorium", "Thorium (fast Chromium-based browser)", "Alex313031.Thorium", false),
		browser("palemoon", "Pale Moon (lightweight Firefox-based browser)", "MoonchildProductions.PaleMoon", false),

		{
			id: "unigetui", category: "install", title: "Install UniGetUI (package manager GUI)", admin: true, recommended: true,
			describe: func(o *options, st *runState) string {
				return "Installs UniGetUI with winget, a graphical front-end for winget and other package managers.\nCommand: winget install --id Devolutions.UniGetUI -e --accept-source-agreements --accept-package-agreements --disable-interactivity"
			},
			run: func(o *options, st *runState) error { return st.wingetInstall("Devolutions.UniGetUI") },
		},
		app("7zip", "7-Zip", "7zip.7zip", false),
		app("vlc", "VLC media player", "VideoLAN.VLC", false),
		app("everything", "Everything (instant file search)", "voidtools.Everything", false),
		app("powertoys", "PowerToys", "Microsoft.PowerToys", false),
		app("notepadpp", "Notepad++", "Notepad++.Notepad++", false),

		{
			id: "edge", category: "bloat", title: "Remove Microsoft Edge", admin: true, recommended: true,
			describe: func(o *options, st *runState) string {
				return strings.Join([]string{
					"Stops Edge, then runs: winget uninstall --id Microsoft.Edge -e --silent",
					`Deletes the Edge install folders under C:\Program Files (x86)\Microsoft\Edge and C:\Program Files\Microsoft\Edge (if present).`,
					"In the desktop user session: removes the Microsoft Edge app package.",
					"Keeps the Edge WebView2 runtime, which many other apps depend on.",
				}, "\n")
			},
			run: removeEdge,
		},
		{
			id: "store", category: "bloat", title: "Remove Microsoft Store", admin: true, recommended: true,
			describe: func(o *options, st *runState) string {
				return strings.Join([]string{
					"Removes Microsoft Store for all users: Get-AppxPackage -AllUsers Microsoft.WindowsStore | Remove-AppxPackage -AllUsers",
					"Removes the provisioned package so it is not reinstalled for new users.",
					`Sets the policy HKLM\SOFTWARE\Policies\Microsoft\WindowsStore\RemoveWindowsStore = 1.`,
					"Note: software installs happen before removals in this plan, so winget-based installs are done first.",
					"Some apps that rely on Store-provided frameworks may fail to install afterwards. See README for how to restore the Store.",
				}, "\n")
			},
			run: removeStore,
		},

		{
			id: "temp", category: "cleanup", title: "Delete temporary files", admin: true, recommended: true,
			describe: func(o *options, st *runState) string {
				return strings.Join([]string{
					`Deletes leftovers in C:\Windows\Temp, %TEMP%, and every user profile's AppData\Local\Temp.`,
					"Files that are in use are skipped. This tool's own folder is excluded: " + st.homeDir,
				}, "\n")
			},
			run: cleanTemp,
		},
		{
			id: "prefetch", category: "cleanup", title: "Clear Windows Prefetch", admin: true, recommended: true,
			describe: func(o *options, st *runState) string {
				return "Deletes C:\\Windows\\Prefetch\\*.pf. Windows rebuilds it; the first launches afterwards are slightly slower."
			},
			run: func(o *options, st *runState) error {
				return st.ps(`Remove-Item -Path "$env:SystemRoot\Prefetch\*.pf" -Force -ErrorAction SilentlyContinue`)
			},
		},
		{
			id: "docache", category: "cleanup", title: "Clear Delivery Optimization cache", admin: true, recommended: true,
			describe: func(o *options, st *runState) string {
				return "Deletes Windows Update download leftovers in the Delivery Optimization cache."
			},
			run: func(o *options, st *runState) error {
				return st.ps(`Remove-Item -Path "$env:SystemRoot\SoftwareDistribution\DeliveryOptimization\*" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path "$env:SystemRoot\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache\*" -Recurse -Force -ErrorAction SilentlyContinue`)
			},
		},
		{
			id: "recycle", category: "cleanup", title: "Empty the Recycle Bin", admin: false, recommended: false,
			describe: func(o *options, st *runState) string {
				return "Runs: Clear-RecycleBin -Force   (for the desktop user)"
			},
			run: func(o *options, st *runState) error {
				return st.userScript(`Clear-RecycleBin -Force -ErrorAction SilentlyContinue`)
			},
		},
		{
			id: "dns", category: "cleanup", title: "Flush the DNS cache", admin: true, recommended: true,
			describe: func(o *options, st *runState) string {
				return "Runs: ipconfig /flushdns"
			},
			run: func(o *options, st *runState) error {
				return st.run("ipconfig.exe", "/flushdns")
			},
		},

		{
			id: "darkmode", category: "settings", title: "Enable dark mode for the desktop user", admin: false, recommended: false,
			describe: func(o *options, st *runState) string {
				return "Sets HKCU\\...\\Themes\\Personalize: AppsUseLightTheme = 0 and SystemUsesLightTheme = 0 for the desktop user."
			},
			run: func(o *options, st *runState) error {
				return st.userScript(`reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" /v AppsUseLightTheme /t REG_DWORD /d 0 /f
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" /v SystemUsesLightTheme /t REG_DWORD /d 0 /f`)
			},
		},
		{
			id: "telemetry", category: "settings", title: "Disable Windows telemetry", admin: true, recommended: true,
			describe: func(o *options, st *runState) string {
				return strings.Join([]string{
					`Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection\AllowTelemetry = 0.`,
					"Disables and stops the DiagTrack and dmwappushservice services.",
				}, "\n")
			},
			run: func(o *options, st *runState) error {
				return st.ps(`reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection" /v AllowTelemetry /t REG_DWORD /d 0 /f
sc.exe config DiagTrack start= disabled
sc.exe stop DiagTrack
sc.exe config dmwappushservice start= disabled`)
			},
		},
		{
			id: "taskbar", category: "settings", title: "Declutter the taskbar", admin: false, recommended: false,
			describe: func(o *options, st *runState) string {
				return "Hides the Search box, Widgets, Chat and Task View button for the desktop user. Restart Explorer to apply."
			},
			run: func(o *options, st *runState) error {
				return st.userScript(`reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Search" /v SearchMode /t REG_DWORD /d 0 /f
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v TaskbarDa /t REG_DWORD /d 0 /f
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v TaskbarMn /t REG_DWORD /d 0 /f
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v ShowTaskViewButton /t REG_DWORD /d 0 /f`)
			},
		},
		{
			id: "tips", category: "settings", title: "Turn off tips and suggestions", admin: false, recommended: true,
			describe: func(o *options, st *runState) string {
				return "Turns off Windows tips, suggestions and promoted content for the desktop user (ContentDeliveryManager settings)."
			},
			run: func(o *options, st *runState) error {
				return st.userScript(`reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" /v SubscribedContent-338388Enabled /t REG_DWORD /d 0 /f
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" /v SubscribedContent-338389Enabled /t REG_DWORD /d 0 /f
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" /v SystemPaneSuggestionsEnabled /t REG_DWORD /d 0 /f
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" /v SoftLandingEnabled /t REG_DWORD /d 0 /f`)
			},
		},
		{
			id: "hibernate", category: "settings", title: "Disable hibernation (frees disk space)", admin: true, recommended: false,
			describe: func(o *options, st *runState) string {
				return "Runs: powercfg /hibernate off\nFrees hiberfil.sys (roughly 40% of RAM). Also disables Fast Startup."
			},
			run: func(o *options, st *runState) error {
				return st.run("powercfg.exe", "/hibernate", "off")
			},
		},
		{
			id: "power", category: "settings", title: "Use the High performance power plan", admin: true, recommended: false,
			describe: func(o *options, st *runState) string {
				return "Runs: powercfg /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c\nNote: on laptops this increases battery drain."
			},
			run: func(o *options, st *runState) error {
				return st.run("powercfg.exe", "/setactive", "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c")
			},
		},

		{
			id: "restart-explorer", category: "final", title: "Restart Explorer", admin: false, recommended: true,
			describe: func(o *options, st *runState) string {
				if !st.shellInSession {
					return "Skipped: Explorer is not running in this session (remote/SSH), so there is nothing to restart here."
				}
				return "Restarts explorer.exe so taskbar and theme changes take effect."
			},
			run: restartExplorer,
		},
	}
}

func actionsIn(actions []*action, categoryID string) []*action {
	var out []*action
	for _, a := range actions {
		if a.category == categoryID {
			out = append(out, a)
		}
	}
	return out
}

func findAction(actions []*action, id string) *action {
	for _, a := range actions {
		if a.id == id {
			return a
		}
	}
	return nil
}

func removeEdge(o *options, st *runState) error {
	st.run("taskkill.exe", "/f", "/im", "msedge.exe") // ignore "not running"
	if err := st.wingetUninstall("Microsoft.Edge"); err != nil {
		st.logf("  winget could not uninstall Edge; continuing with the remaining steps")
	}
	if err := st.ps(`$dirs = @('C:\Program Files (x86)\Microsoft\Edge', 'C:\Program Files\Microsoft\Edge')
foreach ($d in $dirs) {
  if (Test-Path -LiteralPath $d) {
    Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
  }
}`); err != nil {
		return err
	}
	if err := st.userScript(`Get-AppxPackage | Where-Object { $_.Name -like 'Microsoft.MicrosoftEdge*' } | Remove-AppxPackage -ErrorAction SilentlyContinue`); err != nil {
		st.logf("  could not remove the Edge app package: %v", err)
	}
	if _, err := os.Stat(`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`); err == nil {
		return fmt.Errorf("Microsoft Edge still exists at C:\\Program Files (x86)\\Microsoft\\Edge")
	}
	return nil
}

func removeStore(o *options, st *runState) error {
	return st.ps(`Get-AppxPackage -AllUsers -Name Microsoft.WindowsStore | Remove-AppxPackage -AllUsers -ErrorAction SilentlyContinue
Get-AppxProvisionedPackage -Online | Where-Object { $_.DisplayName -like 'Microsoft.WindowsStore*' } | Remove-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue
reg add "HKLM\SOFTWARE\Policies\Microsoft\WindowsStore" /v RemoveWindowsStore /t REG_DWORD /d 1 /f`)
}

func cleanTemp(o *options, st *runState) error {
	script := fmt.Sprintf(`$exclude = '%s'
$targets = @("$env:SystemRoot\Temp", "$env:TEMP") + (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'AppData\Local\Temp' })
foreach ($t in $targets) {
  if (-not (Test-Path -LiteralPath $t)) { continue }
  Get-ChildItem -LiteralPath $t -Force -ErrorAction SilentlyContinue |
    Where-Object { -not $_.FullName.StartsWith($exclude, [StringComparison]::OrdinalIgnoreCase) } |
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
}`, psQuote(st.homeDir))
	return st.ps(script)
}

func restartExplorer(o *options, st *runState) error {
	if o.noRestartExplorer {
		return nil
	}
	if !st.shellInSession {
		st.logf("  Skipped: Explorer is not running in this session.")
		return nil
	}
	st.run("taskkill.exe", "/f", "/im", "explorer.exe")
	time.Sleep(800 * time.Millisecond)
	cmd := exec.Command("explorer.exe")
	return cmd.Start()
}

// ---------------------------------------------------------------------------
// Selection, preview and execution
// ---------------------------------------------------------------------------

var stdin = bufio.NewReader(os.Stdin)

func readLine() (string, bool) {
	line, err := stdin.ReadString('\n')
	if err != nil && line == "" {
		return "", false
	}
	return strings.TrimSpace(line), true
}

func confirm(prompt string, def bool) bool {
	fmt.Print(prompt)
	line, ok := readLine()
	if !ok {
		return false
	}
	switch strings.ToLower(line) {
	case "":
		return def
	case "y", "yes":
		return true
	case "n", "no":
		return false
	default:
		return def
	}
}

func dedupe(in []*action) []*action {
	seen := map[string]bool{}
	var out []*action
	for _, a := range in {
		if seen[a.id] {
			continue
		}
		seen[a.id] = true
		out = append(out, a)
	}
	return out
}

func promptCategory(c category, acts []*action) []*action {
	if len(acts) == 0 {
		return nil
	}
	fmt.Printf("\n== %s ==\n", c.title)
	for i, a := range acts {
		rec := " "
		if a.recommended {
			rec = "*"
		}
		tag := "user"
		if a.admin {
			tag = "admin"
		}
		fmt.Printf("  %d) %s %s [%s]\n", i+1, rec, a.title, tag)
	}
	fmt.Print("Select numbers (1,3), 'a' = all, 'n' = none, Enter = recommended (*): ")
	line, ok := readLine()
	if !ok {
		fmt.Println()
		return nil
	}
	switch strings.ToLower(line) {
	case "a":
		return acts
	case "n":
		return nil
	case "":
		var out []*action
		for _, a := range acts {
			if a.recommended {
				out = append(out, a)
			}
		}
		return out
	}
	var out []*action
	for _, part := range strings.Split(line, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || n < 1 || n > len(acts) {
			fmt.Printf("  (ignoring %q)\n", part)
			continue
		}
		out = append(out, acts[n-1])
	}
	return dedupe(out)
}

func choose(actions []*action, o *options) []*action {
	if len(o.only) > 0 {
		for _, id := range o.only {
			if findAction(actions, id) == nil {
				fmt.Printf("Unknown action id %q (use --list to see ids).\n", id)
				os.Exit(2)
			}
		}
		var out []*action
		for _, a := range actions { // keep catalog order (installs before removals)
			for _, id := range o.only {
				if a.id == id {
					out = append(out, a)
				}
			}
		}
		return filterActions(o, out)
	}
	var out []*action
	if o.all {
		out = append(out, actions...)
	} else {
		for _, c := range categories {
			out = append(out, promptCategory(c, actionsIn(actions, c.id))...)
		}
	}
	return filterActions(o, out)
}

func filterActions(o *options, in []*action) []*action {
	in = dedupe(in)
	if !o.noRestartExplorer {
		return in
	}
	var out []*action
	for _, a := range in {
		if a.id != "restart-explorer" {
			out = append(out, a)
		}
	}
	return out
}

func filterNonAdmin(in []*action) []*action {
	var out []*action
	for _, a := range in {
		if !a.admin {
			out = append(out, a)
		}
	}
	return out
}

func printCatalog(actions []*action) {
	fmt.Println("Actions (use --only id1,id2 to run specific ones):")
	for _, c := range categories {
		acts := actionsIn(actions, c.id)
		if len(acts) == 0 {
			continue
		}
		fmt.Printf("\n%s:\n", c.title)
		for _, a := range acts {
			tag := "user"
			if a.admin {
				tag = "admin"
			}
			rec := ""
			if a.recommended {
				rec = " *"
			}
			fmt.Printf("  %-15s [%s]%s %s\n", a.id, tag, rec, a.title)
		}
	}
}

func printPlan(chosen []*action, o *options, st *runState) {
	fmt.Println("\n---------------- PLAN ----------------")
	fmt.Printf("Running as administrator: %v\n", st.isAdmin)
	if st.shellUser != "" {
		fmt.Printf("Desktop user for user-level changes: %s\n", st.shellUser)
	}
	nAdmin := 0
	for _, a := range chosen {
		if a.admin {
			nAdmin++
		}
	}
	fmt.Printf("%d action(s) selected, %d need administrator rights\n", len(chosen), nAdmin)
	for i, a := range chosen {
		mode := "user"
		if a.admin {
			mode = "admin"
		}
		fmt.Printf("\n%d. %s [%s]\n", i+1, a.title, mode)
		for _, line := range strings.Split(a.describe(o, st), "\n") {
			fmt.Printf("   %s\n", line)
		}
	}
	fmt.Println("\n--------------------------------------")
}

func runAll(chosen []*action, o *options, st *runState) {
	failed := 0
	for i, a := range chosen {
		fmt.Printf("\n>>> [%d/%d] %s\n", i+1, len(chosen), a.title)
		if err := a.run(o, st); err != nil {
			failed++
			st.logf("  FAILED: %v", err)
		} else {
			st.logf("  Done.")
		}
	}
	fmt.Println()
	if failed > 0 {
		st.logf("Finished with %d failed action(s).", failed)
	} else {
		st.logf("All %d action(s) finished.", len(chosen))
	}
	if st.logPath != "" {
		fmt.Printf("Log file: %s\n", st.logPath)
	}
	if failed > 0 {
		os.Exit(1)
	}
}

func elevate(chosen []*action, o *options, st *runState) (int, error) {
	exe, err := os.Executable()
	if err != nil {
		return 1, err
	}
	ids := make([]string, 0, len(chosen))
	for _, a := range chosen {
		ids = append(ids, a.id)
	}
	args := []string{"--only", strings.Join(ids, ","), "--yes", "--home", st.homeDir}
	if o.verbose {
		args = append(args, "--verbose")
	}
	if o.noRestartExplorer {
		args = append(args, "--no-restart-explorer")
	}
	fmt.Println("\nRequesting administrator rights (accept the UAC prompt)...")
	return shellExecuteRunAs(exe, quoteArgs(args))
}

func main() {
	if runtime.GOOS != "windows" {
		fmt.Println("This tool only runs on Windows.")
		os.Exit(1)
	}

	o := parseFlags()
	st := newState(&o)
	actions := allActions()

	if o.list {
		printCatalog(actions)
		return
	}

	fmt.Println("winopt - Windows optimizer. Every change is shown before it runs.")

	chosen := choose(actions, &o)
	if len(chosen) == 0 {
		fmt.Println("\nNothing selected. Nothing was changed.")
		return
	}

	printPlan(chosen, &o, st)

	if o.dryRun {
		fmt.Println("\nDry run: nothing was changed.")
		return
	}

	needAdmin := false
	for _, a := range chosen {
		if a.admin {
			needAdmin = true
		}
	}

	if needAdmin && !st.isAdmin && !o.noElevate {
		if o.yes || confirm("Administrator rights are needed for some actions. Elevate and continue? [Y/n]: ", true) {
			code, err := elevate(chosen, &o, st)
			if err == nil {
				os.Exit(code)
			}
			fmt.Printf("Elevation failed: %v\n", err)
		}
		before := len(chosen)
		chosen = filterNonAdmin(chosen)
		if len(chosen) == 0 {
			fmt.Println("Nothing left to do without administrator rights.")
			return
		}
		fmt.Printf("\nContinuing without administrator rights (%d admin action(s) skipped).\n", before-len(chosen))
	} else if needAdmin && !st.isAdmin && o.noElevate {
		before := len(chosen)
		chosen = filterNonAdmin(chosen)
		fmt.Printf("\n%d action(s) need administrator rights and are skipped (--no-elevate).\n", before-len(chosen))
		if len(chosen) == 0 {
			return
		}
	}

	if !o.yes && !confirm("Proceed with these changes? [y/N]: ", false) {
		fmt.Println("Cancelled. Nothing was changed.")
		return
	}

	runAll(chosen, &o, st)
}
