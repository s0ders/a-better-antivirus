package classify

// What severity is judged by on Windows: the programs stealers run as or hide
// in, the folders only administrators can write to, and how Windows writes
// paths and command lines.

import (
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
)

// systemCritical are the Windows processes ABA never suspends or kills:
// doing so would hang or crash Windows or the desktop.
var systemCritical = set(
	"csrss.exe", "lsass.exe", "wininit.exe", "winlogon.exe", "services.exe", "smss.exe", "svchost.exe",
	"explorer.exe", "dwm.exe", "msmpeng.exe", "fontdrvhost.exe", "lsaiso.exe", "sihost.exe", "ctfmon.exe", "audiodg.exe",
)

// kernelNames are processes without an executable on disk.
var kernelNames = set("system", "registry", "memory compression", "secure system")

// ProtectedProcess reports whether image is one of the Windows processes ABA
// must never freeze. The name alone doesn't count: a stealer calling itself
// svchost.exe in your Temp folder would otherwise be untouchable. It has to be
// the real file, in the folder Windows keeps it in (which only administrators
// can write to).
func (c *Classifier) ProtectedProcess(image string) bool {
	if !strings.Contains(image, `\`) {
		return kernelNames[strings.ToLower(image)]
	}
	name := strings.ToLower(filepath.Base(image))
	if !systemCritical[name] {
		return false
	}
	dir := filepath.Dir(image)
	switch name {
	case "explorer.exe":
		return paths.Same(dir, c.Env.WinDir)
	case "msmpeng.exe":
		return paths.Under(image, filepath.Join(c.Env.ProgramData, `Microsoft\Windows Defender`)) ||
			paths.Under(image, filepath.Join(c.Env.ProgramFiles, "Windows Defender"))
	}
	return paths.Same(dir, filepath.Join(c.Env.WinDir, "System32"))
}

var lolbins = set(
	"powershell.exe", "powershell_ise.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
	"mshta.exe", "rundll32.exe", "regsvr32.exe", "msbuild.exe", "installutil.exe", "regasm.exe",
	"regsvcs.exe", "certutil.exe", "bitsadmin.exe", "curl.exe", "tar.exe", "forfiles.exe",
	"cmstp.exe", "wmic.exe", "xcopy.exe", "robocopy.exe", "findstr.exe", "msxsl.exe", "hh.exe",
	"pcalua.exe", "scriptrunner.exe", "msdt.exe", "esentutl.exe", "expand.exe", "makecab.exe",
	// Windows tools that copy, print out or upload whatever file they're given:
	// a stealer that never opens a file itself has one of these do it.
	"extrac32.exe", "replace.exe", "print.exe", "diantz.exe", "certreq.exe", "clip.exe", "sort.exe",
	"ftp.exe", "scp.exe", "sftp.exe", "ssh.exe", "wsl.exe", "bash.exe",
	// Small console tools that loaders hollow out and run inside.
	"more.com", "choice.exe", "mavinject.exe",
	// .NET Framework tools that stealers (RedLine, AgentTesla, Lumma…) hollow
	// out and run inside, so their reads look like a Microsoft-signed program.
	"applaunch.exe", "vbc.exe", "csc.exe", "jsc.exe", "aspnet_compiler.exe", "addinprocess.exe",
	"addinprocess32.exe", "addinutil.exe", "cvtres.exe", "caspol.exe", "ilasm.exe", "ieexec.exe",
)

// windowsReaders are the Windows programs with a real reason to open a file
// in your profile in the background (preview pane). Any other Windows program
// reading a bait is suspicious: malware hides inside them (injection).
var windowsReaders = set("prevhost.exe")

var runtimes = set(
	"python.exe", "pythonw.exe", "py.exe", "pyw.exe", "node.exe", "java.exe", "javaw.exe",
	"ruby.exe", "rubyw.exe", "perl.exe", "php.exe", "bun.exe", "deno.exe", "autoit3.exe",
	"autohotkey.exe", "autohotkey64.exe", "autohotkeyu64.exe", "dotnet.exe", "lua.exe", "tclsh.exe", "wish.exe",
	"autoit3_x64.exe", "luajit.exe", "electron.exe", "nw.exe",
)

// dropZones are where downloaded and double-clicked files land. AppData is left
// out on purpose: tools installed with npm or pip run their scripts from there.
var dropZones = []struct{ seg, name string }{
	{`\desktop\`, "Desktop"},
	{`\downloads\`, "Downloads folder"},
	{`\appdata\local\temp\`, "Temp folder"},
	{`\windows\temp\`, "Temp folder"},
}

// DroppedScript returns the first argument of a runtime's command line that is
// an absolute path in a drop zone (Desktop, Downloads, Temp), and which zone.
func DroppedScript(cmdline string) (path, where string) {
	args := SplitCommandLine(cmdline)
	for _, a := range args[min(1, len(args)):] {
		if !absPath(a) {
			continue
		}
		if where := dropZone(a); where != "" {
			return a, where
		}
	}
	return "", ""
}

// dropZone reports which drop zone (Desktop, Downloads, Temp) path is in, or "".
func dropZone(path string) string {
	p := strings.ToLower(strings.ReplaceAll(path, "/", `\`)) + `\`
	for _, z := range dropZones {
		if strings.Contains(p, z.seg) {
			return z.name
		}
	}
	return ""
}

// absPath: a drive path (C:\…) or a network path (\\server\…).
func absPath(a string) bool {
	return len(a) >= 3 && (a[1] == ':' && (a[2] == '\\' || a[2] == '/') || strings.HasPrefix(a, `\\`) || strings.HasPrefix(a, `//`))
}

// Runtimes' options that hand them code on the command line, or on standard
// input ("-"), so there's no script file anyone could look at: the way a
// loader runs a stealer it never writes to disk.
var inlineFlags = map[string][]string{
	"python.exe": {"-c", "-"}, "pythonw.exe": {"-c", "-"}, "py.exe": {"-c", "-"}, "pyw.exe": {"-c", "-"},
	"node.exe": {"-e", "--eval", "-p", "--print", "-"}, "bun.exe": {"-e", "--eval", "-p", "--print"},
	"ruby.exe": {"-e"}, "rubyw.exe": {"-e"}, "perl.exe": {"-e", "-E"}, "php.exe": {"-r"},
	"lua.exe": {"-e"}, "luajit.exe": {"-e"},
}

// Runtimes' options whose value is a file of code run before (or instead of)
// the script: a stealer can ride in on one in front of an innocent script.
var codeFlags = map[string][]string{
	"node.exe": {"-r", "--require", "--import", "--loader", "--experimental-loader"},
	"bun.exe":  {"-r", "--preload"},
	"java.exe": {"-jar"}, "javaw.exe": {"-jar"},
}

// Runtimes' options that take a value, as the next argument, that isn't code.
var valueFlags = map[string][]string{
	"python.exe": {"-W", "-X", "--check-hash-based-pycs"}, "pythonw.exe": {"-W", "-X", "--check-hash-based-pycs"},
	"py.exe": {"-W", "-X"}, "pyw.exe": {"-W", "-X"},
	"node.exe":  {"-C", "--conditions", "--title", "--input-type", "--env-file", "--inspect-port"},
	"java.exe":  {"-cp", "-classpath", "--class-path", "-p", "--module-path", "--add-modules"},
	"javaw.exe": {"-cp", "-classpath", "--class-path", "-p", "--module-path", "--add-modules"},
}

// Runtimes whose first word may be a command rather than the script
// (`deno run x.ts`, `bun run x.ts`); "eval" runs the code that follows.
var subcommandRuntimes = set("deno.exe", "bun.exe", "dotnet.exe")

// packageDirs are the global folders package managers install tools into
// (npm install -g, dotnet tool install -g): scripts there were installed.
var packageDirs = []string{`\appdata\roaming\npm\node_modules\`, `\.dotnet\tools\.store\`}

// RuntimeCode looks at the command line of a (signed) scripting runtime for
// code that nobody installed: given on the command line or standard input,
// or a script (or a file loaded ahead of one) sitting in a folder anyone can
// write to that isn't where package managers or the runtime itself keep code.
// It returns why, or "" when the code is installed, or can't be placed (a
// script named relative to a folder ABA doesn't know).
func (c *Classifier) RuntimeCode(image, cmdline string) string {
	name := strings.ToLower(filepath.Base(image))
	args := SplitCommandLine(cmdline)
	if len(args) == 0 {
		return ""
	}
	args = args[1:]
	is := func(list []string, a string) bool {
		for _, f := range list {
			if a == f || (strings.HasPrefix(f, "--") && strings.HasPrefix(a, f+"=")) {
				return true
			}
		}
		return false
	}
	value := func(flag, a string, i int) (string, int) {
		if v, ok := strings.CutPrefix(a, flag+"="); ok {
			return v, i
		}
		if i+1 < len(args) {
			return args[i+1], i + 1
		}
		return "", i
	}
	python := strings.HasPrefix(name, "py")
	inline := func(a string) string {
		return name + " was given its code on the command line (" + a + "), not in a file: how loaders run a stealer they never write to disk"
	}
args:
	for i := 0; i < len(args); i++ {
		a := args[i]
		if is(inlineFlags[name], a) || (subcommandRuntimes[name] && a == "eval") {
			return inline(a)
		}
		// Python's short options combine (-Bc "code"): -c ends them.
		if python && len(a) > 2 && a[0] == '-' && a[1] != '-' {
			if k := strings.IndexByte(a, 'c'); k > 0 && strings.Trim(a[1:k], "bBdEhiIOPqsSuvR") == "" {
				return inline(a)
			}
		}
		for _, f := range codeFlags[name] {
			if a == f || strings.HasPrefix(a, f+"=") {
				var v string
				v, i = value(f, a, i)
				if why := c.userCode(image, v); why != "" {
					return why
				}
				continue args
			}
		}
		for _, f := range valueFlags[name] {
			if a == f {
				i++
				continue args
			}
		}
		if python && a == "-m" {
			return "" // a module: installed code
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		if subcommandRuntimes[name] && !absPath(a) {
			continue // `deno run`, `dotnet exec`…
		}
		// The first word that isn't an option is the script; what follows is
		// the script's own arguments.
		return c.userCode(image, a)
	}
	return ""
}

// userCode returns why script, run by the runtime at image, is code nobody
// installed: an absolute path in a folder anyone can write to, outside the
// runtime's own libraries and the global package folders.
//
// Anything in a user folder can be imitated, so these are kept narrow: the
// libraries next to the runtime (Python's Lib, which is where a venv, pipx or
// uv tool keeps its packages; nvm's node_modules), npm's and dotnet's global
// tool folders. A bare "site-packages" or "node_modules" folder elsewhere
// doesn't count: a stealer could make one.
func (c *Classifier) userCode(image, script string) string {
	if !absPath(script) || c.Env.locate(script, 1) != locUserWritable {
		return ""
	}
	p := strings.ToLower(strings.ReplaceAll(script, "/", `\`))
	for _, d := range packageDirs {
		if strings.Contains(p, d) {
			return ""
		}
	}
	dir := filepath.Dir(image)
	home := dir
	if strings.EqualFold(filepath.Base(dir), "Scripts") { // a venv: home\Scripts\python.exe
		home = filepath.Dir(dir)
	}
	for _, lib := range []string{filepath.Join(home, "Lib"), filepath.Join(dir, "node_modules")} {
		if paths.Under(script, lib) {
			return "" // the runtime's own libraries
		}
	}
	return filepath.Base(image) + " is running " + filepath.Base(script) + " from " + filepath.Dir(script) +
		", a folder anyone can write to and not where installed packages go: a script nobody installed read the bait"
}

// SplitCommandLine splits a Windows command line into arguments (double quotes
// group, a backslash before a quote escapes it).
func SplitCommandLine(s string) []string {
	var args []string
	var cur strings.Builder
	inQuote, have := false, false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '\\' && i+1 < len(s) && s[i+1] == '"':
			cur.WriteByte('"')
			i++
			have = true
		case ch == '"':
			inQuote = !inQuote
			have = true
		case (ch == ' ' || ch == '\t') && !inQuote:
			if have {
				args = append(args, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteByte(ch)
			have = true
		}
	}
	if have {
		args = append(args, cur.String())
	}
	return args
}

// Built-in ignores: real-time AV and the search indexer touch everything.
// Matched on full path (dirs are admin-only), plus a Microsoft signature when known.
var builtinIgnore = []string{
	`%ProgramData%\Microsoft\Windows Defender\Platform\*\MsMpEng.exe`,
	`%ProgramData%\Microsoft\Windows Defender\Platform\*\MpDefenderCoreService.exe`,
	`%ProgramData%\Microsoft\Windows Defender\Platform\*\NisSrv.exe`,
	`%ProgramFiles%\Windows Defender\MsMpEng.exe`,
	`%SystemRoot%\System32\SearchProtocolHost.exe`,
	`%SystemRoot%\System32\SearchIndexer.exe`,
	`%SystemRoot%\System32\SearchFilterHost.exe`,
}

// osVendor reports whether signer is the maker of the operating system.
func osVendor(signer string) bool { return strings.Contains(signer, "Microsoft") }

type Env struct {
	WinDir, WinTemp, ProgramFiles, ProgramFilesX86, ProgramData string
}

// DefaultEnv is this machine's: from its settings, not the environment (an
// elevated CLI has the person's own variables; see package sysenv).
func DefaultEnv() Env {
	m := sysenv.Machine().Defaults()
	return Env{
		WinDir:          m.SystemRoot,
		WinTemp:         filepath.Join(m.SystemRoot, "Temp"),
		ProgramFiles:    m.ProgramFiles,
		ProgramFilesX86: m.ProgramFilesX86,
		ProgramData:     m.ProgramData,
	}
}

func (e Env) expand(p string) string {
	r := strings.NewReplacer("%ProgramData%", e.ProgramData, "%ProgramFiles%", e.ProgramFiles, "%SystemRoot%", e.WinDir)
	return r.Replace(p)
}

func (e Env) locate(image string, pid uint32) location {
	if pid == 4 || image == "" || strings.EqualFold(image, "System") {
		return locKernel
	}
	switch {
	case paths.Under(image, e.WinTemp):
		return locUserWritable
	case paths.Under(image, e.WinDir):
		return locSystem
	case paths.Under(image, e.ProgramFiles), e.ProgramFilesX86 != "" && paths.Under(image, e.ProgramFilesX86):
		return locProgramFiles
	case paths.Under(image, filepath.Join(e.ProgramData, `Microsoft\Windows Defender\Platform`)):
		return locProgramFiles
	}
	return locUserWritable
}

// byLocation is the verdict for a program that none of the earlier rules
// settled: by where it lives and who signed it.
func (c *Classifier) byLocation(image, name string, pid uint32, loc location, sig *provenance.Result, sigNote string) Verdict {
	valid := sig != nil && sig.Valid
	signer := ""
	if sig != nil {
		signer = sig.Signer
	}
	switch loc {
	case locSystem:
		// Being in the Windows folder proves nothing by itself: a few of its
		// subfolders (Tasks, tracing, spool\drivers\color…) can be written to
		// without admin rights. What Windows ships is signed by Microsoft.
		microsoft := valid && strings.Contains(signer, "Microsoft")
		if microsoft && (windowsReaders[name] || (c.UserSession != nil && !c.UserSession(pid))) {
			return Verdict{Tier: config.TierInfo, Reasons: []string{"Windows component", sigNote}}
		}
		if microsoft {
			return Verdict{Tier: config.TierWarn, Reasons: []string{name + " (part of Windows) has no reason to read app data: fine if you were copying or opening these files yourself, but malware also hides inside Windows programs", sigNote}}
		}
		if valid {
			return Verdict{Tier: config.TierWarn, Reasons: []string{"program inside the Windows folder that isn't from Microsoft", sigNote}}
		}
		if sig == nil {
			return Verdict{Tier: config.TierWarn, Reasons: []string{"program inside the Windows folder", sigNote}}
		}
		return Verdict{Tier: config.TierCritical, Reasons: []string{"unsigned program inside the Windows folder (" + shortDir(image) + "): everything Windows ships is signed, and parts of that folder can be written to without admin rights", sigNote}}
	case locProgramFiles:
		if valid {
			return Verdict{Tier: config.TierInfo, Reasons: []string{"installed program (Program Files)", sigNote}}
		}
		return Verdict{Tier: config.TierWarn, Reasons: []string{"unsigned program in Program Files", sigNote}}
	default:
		if valid {
			// A signature says who made a program, not that it's safe: stealers
			// are often signed with stolen or bought certificates. What gives
			// one away is where it came from. (Windows' own programs that run
			// from Windows\Temp in the background, for updates, are left out.)
			system := osVendor(signer) && c.UserSession != nil && !c.UserSession(pid)
			if where := dropZone(image); where != "" && !system {
				return Verdict{Tier: config.TierCritical, Reasons: []string{"signed program running from your " + where + " (" + shortDir(image) +
					"): installed software doesn't run from there, and stealers are often signed with stolen certificates", sigNote}}
			}
			// The Mark of the Web only ever makes a read more serious: a stealer
			// gains nothing by marking itself as downloaded.
			if c.Downloaded != nil && !system {
				if from := c.Downloaded(image); from != "" {
					return Verdict{Tier: config.TierCritical, Reasons: []string{"signed program downloaded from " + from +
						" and run from a user folder without being installed: stealers are often signed with stolen certificates", sigNote}}
				}
			}
			return Verdict{Tier: config.TierWarn, Reasons: []string{"signed program running from a user-writable folder", sigNote}}
		}
		return Verdict{Tier: config.TierCritical, Reasons: []string{"unsigned program running from a user-writable folder (" + shortDir(image) + "): typical of stealers", sigNote}}
	}
}

var (
	globMu    sync.Mutex
	globCache = map[string]*regexp.Regexp{}
)

// Glob matches a Windows path pattern case-insensitively: '*' within a path
// segment, '**' across segments, '?' one character.
func Glob(pattern, path string) bool {
	globMu.Lock()
	re, ok := globCache[pattern]
	globMu.Unlock()
	if !ok {
		var b strings.Builder
		b.WriteString("(?i)^")
		p := strings.ReplaceAll(pattern, "/", `\`)
		for i := 0; i < len(p); i++ {
			switch {
			case strings.HasPrefix(p[i:], "**"):
				b.WriteString(`.*`)
				i++
			case p[i] == '*':
				b.WriteString(`[^\\]*`)
			case p[i] == '?':
				b.WriteString(`[^\\]`)
			default:
				b.WriteString(regexp.QuoteMeta(string(p[i])))
			}
		}
		b.WriteString("$")
		re = regexp.MustCompile(b.String())
		globMu.Lock()
		globCache[pattern] = re
		globMu.Unlock()
	}
	return re.MatchString(strings.ReplaceAll(path, "/", `\`))
}

var versionRun = regexp.MustCompile(`\d+(?:[.\-_]\d+)+`)

// GeneralizePath turns version-specific paths into a stable ignore pattern, e.g.
// ...\Discord\app-1.0.9172\Discord.exe -> ...\Discord\app-*\Discord.exe
func GeneralizePath(image string) string {
	segs := strings.Split(image, `\`)
	for i := 0; i < len(segs)-1; i++ { // keep the file name exact
		segs[i] = versionRun.ReplaceAllString(segs[i], "*")
	}
	return strings.Join(segs, `\`)
}

// byOrigin lets an operating system judge a reader by more than its own
// program, ahead of the rules in classify.go. Windows doesn't need to: who
// signed the program settles it.
func (c *Classifier) byOrigin(image, name string, pid uint32, sig *provenance.Result, sigNote string) (Verdict, bool) {
	return Verdict{}, false
}

// sweepsAllowed reports whether the operating system's rules let this reader
// go through many apps' data (besides builtinIgnore and your own rules).
func (c *Classifier) sweepsAllowed(image string, pid uint32) bool { return false }

// sameStart lets an operating system add to what a rule pinned to a command
// line (or a folder) requires: that it was started the way it was when you
// trusted it. Nothing more is asked here.
func (c *Classifier) sameStart(r config.IgnoreRule, pid uint32) bool { return true }

// SweepTrustable reports whether a reader that went through several apps'
// data may be trusted permanently by its exact command line (a scheduled
// backup). Not here: see trust.Rule.
func SweepTrustable(image string) bool { return false }
