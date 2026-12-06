package locate

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Options configures how Run probes the local system.
type Options struct {
	All         bool
	Verbose     bool
	ShellDef    string
	HomeDir     string
	WorkDir     string
	PathEnv     string
	Environ     []string
	ServiceDirs []ServiceDir
	RunCmd      func(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ServiceDir describes a directory scanned for LaunchAgents, LaunchDaemons, or Homebrew configs.
type ServiceDir struct {
	Path  string
	Scope string
	Kind  string // "service" or "config"
}

// Result holds all probe findings for a single target.
type Result struct {
	Target     string         `json:"target"`
	ElapsedMs  int64          `json:"elapsed_ms"`
	Ports      []PortMatch    `json:"ports,omitempty"`
	Paths      []PathMatch    `json:"paths,omitempty"`
	Brew       []BrewOrigin   `json:"brew,omitempty"`
	Shell      *ShellInfo     `json:"shell,omitempty"`
	Env        *EnvInfo       `json:"env,omitempty"`
	Services   []ServiceMatch `json:"services,omitempty"`
	Configs    []ConfigMatch  `json:"configs,omitempty"`
	Apps       []AppOrigin    `json:"apps,omitempty"`
	PortErrors []string       `json:"port_errors,omitempty"`
}

// Found reports whether at least one probe produced a finding.
func (r Result) Found() bool {
	if len(r.Ports) > 0 || len(r.Paths) > 0 || len(r.Brew) > 0 || len(r.Services) > 0 || len(r.Configs) > 0 || len(r.Apps) > 0 {
		return true
	}
	if r.Shell != nil && (r.Shell.Summary != "" || len(r.Shell.Origins) > 0) {
		return true
	}
	if r.Env != nil && (r.Env.Set || len(r.Env.Origins) > 0) {
		return true
	}
	return false
}

// PortMatch describes a process listening on or bound to a network port.
type PortMatch struct {
	Command  string   `json:"command"`
	PID      int      `json:"pid"`
	User     string   `json:"user"`
	Protocol string   `json:"protocol"`
	Address  string   `json:"address"`
	ExecPath string   `json:"exec_path,omitempty"`
	BrewPkg  string   `json:"brew_pkg,omitempty"`
	Services []string `json:"services,omitempty"`
}

// PathMatch describes an executable found in $PATH.
type PathMatch struct {
	Path     string `json:"path"`
	RealPath string `json:"real_path,omitempty"`
	Shadowed bool   `json:"shadowed,omitempty"`
	BrewPkg  string `json:"brew_pkg,omitempty"`
	BrewKind string `json:"brew_kind,omitempty"`
}

// BrewOrigin describes a Homebrew Cellar or Caskroom package origin.
type BrewOrigin struct {
	Kind    string `json:"kind"` // "formula" or "cask"
	Package string `json:"package"`
	Version string `json:"version,omitempty"`
	Path    string `json:"path"`
}

// ShellInfo describes shell alias, function, or builtin definitions and their source origins.
type ShellInfo struct {
	Kind    string        `json:"kind,omitempty"` // "alias", "func", "builtin"
	Summary string        `json:"summary,omitempty"`
	Origins []ShellOrigin `json:"origins,omitempty"`
}

// ShellOrigin identifies the exact file and line where an alias or function is defined.
type ShellOrigin struct {
	Kind    string `json:"kind"` // "alias" or "func"
	File    string `json:"file"`
	Line    int    `json:"line"`
	Snippet string `json:"snippet,omitempty"`
}

// EnvInfo describes an environment variable's current status and config file assignments.
type EnvInfo struct {
	Name     string      `json:"name"`
	Set      bool        `json:"set"`
	Redacted bool        `json:"redacted,omitempty"`
	Value    string      `json:"value,omitempty"`
	Origins  []EnvOrigin `json:"origins,omitempty"`
}

// EnvOrigin identifies the exact file and line where an environment variable is assigned.
type EnvOrigin struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Snippet string `json:"snippet,omitempty"`
}

// ServiceMatch describes a LaunchAgent, LaunchDaemon, or service plist.
type ServiceMatch struct {
	Scope string `json:"scope"`
	Path  string `json:"path"`
}

// ConfigMatch describes a matching configuration file or directory.
type ConfigMatch struct {
	Scope string `json:"scope"`
	Path  string `json:"path"`
	IsDir bool   `json:"is_dir,omitempty"`
}

var sensitiveTokens = []string{
	"KEY", "SECRET", "TOKEN", "PASS", "AUTH", "CRED",
	"PRIVATE", "COOKIE", "SESSION", "JWT", "BEARER",
	"API", "CERT", "SALT", "SIGN",
}

// IsSensitiveEnvName reports whether an environment variable name looks like a secret
// whose value must be redacted.
func IsSensitiveEnvName(name string) bool {
	upper := strings.ToUpper(name)
	for _, tok := range sensitiveTokens {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	return false
}

// ParsePortTarget checks whether target is a port specifier such as ":8080", "8080",
// "tcp:8080", or "udp:53".
func ParsePortTarget(target string) (proto string, port string, ok bool) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", "", false
	}

	lower := strings.ToLower(t)
	switch {
	case strings.HasPrefix(lower, "tcp:"):
		proto = "tcp"
		port = t[4:]
	case strings.HasPrefix(lower, "udp:"):
		proto = "udp"
		port = t[4:]
	case strings.HasPrefix(t, ":"):
		port = t[1:]
	default:
		port = t
	}

	if port == "" {
		return "", "", false
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", "", false
	}
	return proto, strconv.Itoa(n), true
}

// IsEnvTarget reports whether target is currently set in environ or matches the
// ALL_CAPS_UNDERSCORE environment variable naming convention.
func IsEnvTarget(target string, environ []string) bool {
	if target == "" {
		return false
	}
	prefix := target + "="
	for _, kv := range environ {
		if strings.HasPrefix(kv, prefix) {
			return true
		}
	}
	if len(target) < 2 {
		return false
	}
	if target[0] < 'A' || target[0] > 'Z' {
		return false
	}
	for i := 1; i < len(target); i++ {
		c := target[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func defaultRunCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	return cmd.Output()
}

func defaultServiceDirs(home string) []ServiceDir {
	var dirs []ServiceDir
	if home != "" {
		dirs = append(dirs, ServiceDir{
			Path:  filepath.Join(home, "Library", "LaunchAgents"),
			Scope: "LaunchAgent (user)",
			Kind:  "service",
		})
	}
	dirs = append(dirs,
		ServiceDir{
			Path:  "/Library/LaunchAgents",
			Scope: "LaunchAgent (system)",
			Kind:  "service",
		},
		ServiceDir{
			Path:  "/Library/LaunchDaemons",
			Scope: "LaunchDaemon",
			Kind:  "service",
		},
		ServiceDir{
			Path:  "/opt/homebrew/etc",
			Scope: "Homebrew",
			Kind:  "config",
		},
	)
	return dirs
}

// Run executes the relevant probes concurrently for target and returns the aggregated Result.
func Run(ctx context.Context, target string, opts Options) Result {
	start := time.Now()
	res := Result{Target: target}

	if opts.HomeDir == "" {
		opts.HomeDir, _ = os.UserHomeDir()
	}
	if opts.WorkDir == "" {
		opts.WorkDir, _ = os.Getwd()
	}
	if opts.PathEnv == "" && opts.Environ == nil {
		opts.PathEnv = os.Getenv("PATH")
	}
	if opts.Environ == nil {
		opts.Environ = os.Environ()
	}
	if opts.ShellDef == "" {
		opts.ShellDef = os.Getenv("SWHERE_SHELL_DEF")
	}
	if opts.ServiceDirs == nil {
		opts.ServiceDirs = defaultServiceDirs(opts.HomeDir)
	}
	if opts.RunCmd == nil {
		opts.RunCmd = defaultRunCmd
	}

	proto, port, isPort := ParsePortTarget(target)
	isEnv := IsEnvTarget(target, opts.Environ)

	runPort := isPort
	runPath := !isPort || opts.All
	runShell := !isPort || opts.All
	runEnv := isEnv || opts.All
	runServiceConfig := !isPort || opts.All

	var (
		wg sync.WaitGroup
		mu sync.Mutex
	)

	if runPort {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ports, errs := probePort(ctx, proto, port, opts)
			mu.Lock()
			res.Ports = ports
			res.PortErrors = errs
			mu.Unlock()
		}()
	}

	if runPath {
		wg.Add(1)
		go func() {
			defer wg.Done()
			paths, brews := probePath(target, opts.PathEnv)
			mu.Lock()
			res.Paths = paths
			res.Brew = brews
			mu.Unlock()
		}()
	}

	if runShell {
		wg.Add(1)
		go func() {
			defer wg.Done()
			shellInfo := probeShell(target, opts.HomeDir, opts.ShellDef)
			mu.Lock()
			res.Shell = shellInfo
			mu.Unlock()
		}()
	}

	if runEnv {
		wg.Add(1)
		go func() {
			defer wg.Done()
			envInfo := probeEnv(target, opts.HomeDir, opts.WorkDir, opts.Environ)
			mu.Lock()
			res.Env = envInfo
			mu.Unlock()
		}()
	}

	if runServiceConfig {
		wg.Add(1)
		go func() {
			defer wg.Done()
			services, configs := probeServicesAndConfigs(target, opts.HomeDir, opts.ServiceDirs)
			mu.Lock()
			res.Services = services
			res.Configs = configs
			mu.Unlock()
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			apps := probeApp(ctx, target, opts.HomeDir)
			mu.Lock()
			res.Apps = apps
			mu.Unlock()
		}()
	}

	wg.Wait()
	res.ElapsedMs = time.Since(start).Milliseconds()
	return res
}

// probePort inspects processes listening on or bound to a given port via lsof and ps.
func probePort(ctx context.Context, proto, port string, opts Options) ([]PortMatch, []string) {
	spec := ":" + port
	switch proto {
	case "tcp":
		spec = "TCP:" + port
	case "udp":
		spec = "UDP:" + port
	}

	cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	out, err := opts.RunCmd(cmdCtx, "lsof", "-nP", "-i", spec)
	if err != nil && len(out) == 0 {
		// lsof exits 1 when no matching sockets are found; treat empty output as no match.
		return nil, nil
	}

	matches := parseLsofOutput(string(out))
	if len(matches) == 0 {
		return nil, nil
	}

	// Resolve executable paths per unique PID.
	pidExec := make(map[int]string)
	for _, m := range matches {
		if m.PID <= 0 {
			continue
		}
		if _, seen := pidExec[m.PID]; seen {
			continue
		}
		pCtx, pCancel := context.WithTimeout(ctx, 1*time.Second)
		pOut, pErr := opts.RunCmd(pCtx, "ps", "-p", strconv.Itoa(m.PID), "-o", "comm=")
		pCancel()
		if pErr == nil {
			pidExec[m.PID] = strings.TrimSpace(string(pOut))
		}
	}

	for i := range matches {
		execPath := pidExec[matches[i].PID]
		matches[i].ExecPath = execPath
		if execPath != "" {
			if resolved, err := filepath.EvalSymlinks(execPath); err == nil {
				if origin, ok := detectBrewOrigin(resolved); ok {
					matches[i].BrewPkg = origin.Package
				}
			}
			if matches[i].BrewPkg == "" {
				if origin, ok := detectBrewOrigin(execPath); ok {
					matches[i].BrewPkg = origin.Package
				}
			}
		}
		matches[i].Services = crossRefPortServices(matches[i].Command, execPath, opts.ServiceDirs)
	}

	return matches, nil
}

func parseLsofOutput(out string) []PortMatch {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) <= 1 {
		return nil
	}

	seen := make(map[string]bool)
	var matches []PortMatch
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		pid, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		cmd := fields[0]
		user := fields[2]
		node := fields[7]
		addr := strings.Join(fields[8:], " ")
		key := strconv.Itoa(pid) + "|" + node + "|" + addr
		if seen[key] {
			continue
		}
		seen[key] = true
		matches = append(matches, PortMatch{
			Command:  cmd,
			PID:      pid,
			User:     user,
			Protocol: node,
			Address:  addr,
		})
	}
	return matches
}

func crossRefPortServices(command, execPath string, serviceDirs []ServiceDir) []string {
	var needles []string
	if len(command) >= 2 {
		needles = append(needles, strings.ToLower(command))
	}
	if execPath != "" {
		base := strings.ToLower(filepath.Base(execPath))
		if len(base) >= 2 && (len(needles) == 0 || needles[0] != base) {
			needles = append(needles, base)
		}
	}
	if len(needles) == 0 {
		return nil
	}

	seen := make(map[string]bool)
	var found []string
	for _, dir := range serviceDirs {
		if dir.Kind != "service" {
			continue
		}
		entries, err := os.ReadDir(dir.Path)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".plist") {
				continue
			}
			full := filepath.Join(dir.Path, e.Name())
			lowerName := strings.ToLower(e.Name())
			matched := false
			for _, n := range needles {
				if strings.Contains(lowerName, n) {
					matched = true
					break
				}
			}
			if !matched && execPath != "" {
				if info, err := e.Info(); err == nil && info.Size() <= 64*1024 {
					if data, err := os.ReadFile(full); err == nil {
						if strings.Contains(string(data), execPath) {
							matched = true
						}
					}
				}
			}
			if matched && !seen[full] {
				seen[full] = true
				found = append(found, full)
			}
		}
	}
	sort.Strings(found)
	return found
}

// probePath scans every directory in $PATH in precedence order for executables matching target.
func probePath(target, pathEnv string) ([]PathMatch, []BrewOrigin) {
	if target == "" || strings.ContainsRune(target, os.PathSeparator) {
		return nil, nil
	}

	dirs := filepath.SplitList(pathEnv)
	seenDirs := make(map[string]bool, len(dirs))
	seenBrew := make(map[string]bool)

	var matches []PathMatch
	var brews []BrewOrigin

	for _, rawDir := range dirs {
		if rawDir == "" {
			rawDir = "."
		}
		dir := filepath.Clean(rawDir)
		if seenDirs[dir] {
			continue
		}
		seenDirs[dir] = true

		candidate := filepath.Join(dir, target)
		info, err := os.Stat(candidate)
		if err != nil || info.IsDir() || info.Mode()&0111 == 0 {
			continue
		}

		realPath, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			realPath = ""
		}

		pm := PathMatch{
			Path:     candidate,
			RealPath: realPath,
			Shadowed: len(matches) > 0,
		}

		checkPath := realPath
		if checkPath == "" {
			checkPath = candidate
		}
		if origin, ok := detectBrewOrigin(checkPath); ok {
			pm.BrewPkg = origin.Package
			pm.BrewKind = origin.Kind
			brewKey := origin.Kind + ":" + origin.Package + ":" + origin.Version
			if !seenBrew[brewKey] {
				seenBrew[brewKey] = true
				brews = append(brews, origin)
			}
		}

		matches = append(matches, pm)
	}

	return matches, brews
}

// detectBrewOrigin checks whether path points into a Homebrew Cellar, Caskroom, or opt prefix.
func detectBrewOrigin(p string) (BrewOrigin, bool) {
	clean := filepath.Clean(p)
	prefixes := []struct {
		prefix string
		kind   string
	}{
		{"/opt/homebrew/Cellar/", "formula"},
		{"/usr/local/Cellar/", "formula"},
		{"/opt/homebrew/Caskroom/", "cask"},
		{"/usr/local/Caskroom/", "cask"},
		{"/opt/homebrew/opt/", "formula"},
		{"/usr/local/opt/", "formula"},
	}

	for _, pf := range prefixes {
		if strings.HasPrefix(clean, pf.prefix) {
			rest := strings.TrimPrefix(clean, pf.prefix)
			parts := strings.Split(rest, string(os.PathSeparator))
			if len(parts) >= 1 && parts[0] != "" {
				origin := BrewOrigin{
					Kind:    pf.kind,
					Package: parts[0],
					Path:    filepath.Join(pf.prefix, parts[0]),
				}
				if strings.Contains(pf.prefix, "Cellar") || strings.Contains(pf.prefix, "Caskroom") {
					if len(parts) >= 2 && parts[1] != "" {
						origin.Version = parts[1]
						origin.Path = filepath.Join(pf.prefix, parts[0], parts[1])
					}
				}
				return origin, true
			}
		}
	}
	return BrewOrigin{}, false
}

// shellConfigFiles returns the ordered list of shell files to scan for definitions or env exports.
func shellConfigFiles(home string, includeEnvFiles bool, workDir string) []string {
	var files []string
	if home != "" {
		if includeEnvFiles {
			files = append(files,
				filepath.Join(home, ".zshenv"),
				filepath.Join(home, ".zshrc"),
				filepath.Join(home, ".zprofile"),
				filepath.Join(home, ".aliases"),
			)
		} else {
			files = append(files,
				filepath.Join(home, ".zshrc"),
				filepath.Join(home, ".zshenv"),
				filepath.Join(home, ".zprofile"),
				filepath.Join(home, ".aliases"),
			)
		}

		zshD := filepath.Join(home, ".zsh.d")
		if entries, err := os.ReadDir(zshD); err == nil {
			var extra []string
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				ext := strings.ToLower(filepath.Ext(e.Name()))
				if ext == ".zsh" || ext == ".sh" {
					extra = append(extra, filepath.Join(zshD, e.Name()))
				}
			}
			sort.Strings(extra)
			files = append(files, extra...)
		}
	}

	if includeEnvFiles && workDir != "" {
		files = append(files,
			filepath.Join(workDir, ".env"),
			filepath.Join(workDir, ".env.local"),
		)
	}
	return files
}

// probeShell inspects SWHERE_SHELL_DEF and searches shell config files and ~/.zfuncs for definitions.
func probeShell(target, home, shellDef string) *ShellInfo {
	if target == "" {
		return nil
	}

	info := &ShellInfo{}

	trimmedDef := strings.TrimSpace(shellDef)
	if trimmedDef != "" && !strings.Contains(trimmedDef, "not found") {
		switch {
		case strings.Contains(trimmedDef, "is an alias for "):
			info.Kind = "alias"
			info.Summary = trimmedDef
		case strings.Contains(trimmedDef, "is a shell function"):
			info.Kind = "func"
			info.Summary = trimmedDef
		case strings.Contains(trimmedDef, "is a shell builtin") || strings.Contains(trimmedDef, "is a reserved word"):
			info.Kind = "builtin"
			info.Summary = trimmedDef
		}
	}

	quoted := regexp.QuoteMeta(target)
	aliasRe := regexp.MustCompile(`^\s*alias\s+(?:-[A-Za-z]+\s+)*(?:--\s+)?['"]?` + quoted + `['"]?=`)
	funcKeywordRe := regexp.MustCompile(`^\s*function\s+` + quoted + `(?:\s*\(\s*\))?(?:\s*\{|\s*$)`)
	funcParenRe := regexp.MustCompile(`^\s*` + quoted + `\s*\(\s*\)\s*(?:\{|$)`)

	for _, file := range shellConfigFiles(home, false, "") {
		f, err := os.Open(file)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		lineNo := 0
		for scanner.Scan() {
			lineNo++
			line := scanner.Text()
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if aliasRe.MatchString(line) {
				info.Origins = append(info.Origins, ShellOrigin{
					Kind:    "alias",
					File:    file,
					Line:    lineNo,
					Snippet: truncateSnippet(trimmed, 120),
				})
				if info.Kind == "" {
					info.Kind = "alias"
				}
			} else if funcKeywordRe.MatchString(line) || funcParenRe.MatchString(line) {
				info.Origins = append(info.Origins, ShellOrigin{
					Kind:    "func",
					File:    file,
					Line:    lineNo,
					Snippet: truncateSnippet(trimmed, 120),
				})
				if info.Kind == "" {
					info.Kind = "func"
				}
			}
		}
		_ = f.Close()
	}

	if home != "" {
		zfuncPath := filepath.Join(home, ".zfuncs", target)
		if st, err := os.Stat(zfuncPath); err == nil && !st.IsDir() {
			info.Origins = append(info.Origins, ShellOrigin{
				Kind:    "func",
				File:    zfuncPath,
				Line:    1,
				Snippet: "autoload function",
			})
			if info.Kind == "" {
				info.Kind = "func"
			}
		}
	}

	if info.Summary == "" && len(info.Origins) == 0 {
		return nil
	}
	return info
}

// probeEnv checks the current environment and searches shell/.env files for assignments.
func probeEnv(target, home, workDir string, environ []string) *EnvInfo {
	if target == "" {
		return nil
	}

	redacted := IsSensitiveEnvName(target)
	info := &EnvInfo{
		Name:     target,
		Redacted: redacted,
	}

	prefix := target + "="
	for _, kv := range environ {
		if strings.HasPrefix(kv, prefix) {
			info.Set = true
			if !redacted {
				info.Value = strings.TrimPrefix(kv, prefix)
			}
			break
		}
	}

	quoted := regexp.QuoteMeta(target)
	assignRe := regexp.MustCompile(`^\s*(?:export\s+|typeset\s+(?:-[A-Za-z]+\s+)*)?` + quoted + `=`)

	for _, file := range shellConfigFiles(home, true, workDir) {
		f, err := os.Open(file)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		lineNo := 0
		for scanner.Scan() {
			lineNo++
			line := scanner.Text()
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if assignRe.MatchString(line) {
				snippet := truncateSnippet(trimmed, 120)
				if redacted {
					snippet = "(redacted)"
				}
				info.Origins = append(info.Origins, EnvOrigin{
					File:    file,
					Line:    lineNo,
					Snippet: snippet,
				})
			}
		}
		_ = f.Close()
	}

	if !info.Set && len(info.Origins) == 0 {
		return nil
	}
	return info
}

// probeServicesAndConfigs scans LaunchAgents, LaunchDaemons, /opt/homebrew/etc, ~/.config, and $HOME dotfiles.
func probeServicesAndConfigs(target, home string, serviceDirs []ServiceDir) ([]ServiceMatch, []ConfigMatch) {
	if target == "" {
		return nil, nil
	}

	lowerTarget := strings.ToLower(target)
	var services []ServiceMatch
	var configs []ConfigMatch
	seenServices := make(map[string]bool)
	seenConfigs := make(map[string]bool)

	for _, dir := range serviceDirs {
		entries, err := os.ReadDir(dir.Path)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			lowerName := strings.ToLower(name)
			matched := false
			if len(lowerTarget) >= 2 {
				matched = strings.Contains(lowerName, lowerTarget)
			} else {
				stem := strings.TrimSuffix(lowerName, filepath.Ext(lowerName))
				matched = stem == lowerTarget
			}
			if !matched {
				continue
			}

			full := filepath.Join(dir.Path, name)
			if dir.Kind == "service" || strings.HasSuffix(lowerName, ".plist") {
				if !seenServices[full] {
					seenServices[full] = true
					services = append(services, ServiceMatch{
						Scope: dir.Scope,
						Path:  full,
					})
				}
			} else {
				if !seenConfigs[full] {
					seenConfigs[full] = true
					configs = append(configs, ConfigMatch{
						Scope: dir.Scope,
						Path:  full,
						IsDir: e.IsDir(),
					})
				}
			}
		}
	}

	if home != "" {
		// ~/.config/<target> and ~/.config/<target>.*
		xdgDir := filepath.Join(home, ".config")
		if entries, err := os.ReadDir(xdgDir); err == nil {
			for _, e := range entries {
				lowerName := strings.ToLower(e.Name())
				if lowerName == lowerTarget || strings.HasPrefix(lowerName, lowerTarget+".") {
					full := filepath.Join(xdgDir, e.Name())
					if !seenConfigs[full] {
						seenConfigs[full] = true
						configs = append(configs, ConfigMatch{
							Scope: "xdg",
							Path:  full,
							IsDir: e.IsDir(),
						})
					}
				}
			}
		}

		// ~/.<target>* dotfiles in $HOME
		if entries, err := os.ReadDir(home); err == nil {
			dotPrefix := "." + lowerTarget
			for _, e := range entries {
				name := e.Name()
				if !strings.HasPrefix(name, ".") || name == "." || name == ".." {
					continue
				}
				if name == ".DS_Store" || name == ".Trash" || name == ".CFUserTextEncoding" {
					continue
				}
				lowerName := strings.ToLower(name)
				matched := lowerName == dotPrefix || (len(lowerTarget) >= 2 && strings.HasPrefix(lowerName, dotPrefix))
				if !matched {
					continue
				}
				full := filepath.Join(home, name)
				if !seenConfigs[full] {
					seenConfigs[full] = true
					configs = append(configs, ConfigMatch{
						Scope: "home",
						Path:  full,
						IsDir: e.IsDir(),
					})
				}
			}
		}
	}

	sort.Slice(services, func(i, j int) bool { return services[i].Path < services[j].Path })
	sort.Slice(configs, func(i, j int) bool { return configs[i].Path < configs[j].Path })
	return services, configs
}

func truncateSnippet(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}
