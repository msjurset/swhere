package locate

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// AppOrigin describes a macOS .app bundle and how it was installed.
type AppOrigin struct {
	Name        string   `json:"name"`
	Path        string   `json:"path"`
	BundleID    string   `json:"bundle_id,omitempty"`
	Version     string   `json:"version,omitempty"`
	Installer   string   `json:"installer"`
	BrewCask    string   `json:"brew_cask,omitempty"`
	PkgID       string   `json:"pkg_id,omitempty"`
	InstallHist string   `json:"install_history,omitempty"`
	Authority   string   `json:"authority,omitempty"`
	WhereFroms  []string `json:"where_froms,omitempty"`
}

func probeApp(ctx context.Context, target, homeDir string) []AppOrigin {
	if runtime.GOOS != "darwin" {
		return nil
	}
	appPath := findMacAppBundle(target, homeDir)
	if appPath == "" {
		return nil
	}
	return []AppOrigin{inspectAppBundle(ctx, appPath)}
}

func findMacAppBundle(target, homeDir string) string {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return ""
	}
	// Direct path to a .app bundle
	if strings.HasSuffix(strings.ToLower(trimmed), ".app") {
		p := trimmed
		if strings.HasPrefix(p, "~/") && homeDir != "" {
			p = filepath.Join(homeDir, p[2:])
		}
		if info, err := os.Stat(p); err == nil && info.IsDir() {
			return p
		}
	}

	want := strings.ToLower(strings.TrimSuffix(trimmed, ".app")) + ".app"
	var dirs []string
	dirs = append(dirs, "/Applications")
	if homeDir != "" {
		dirs = append(dirs, filepath.Join(homeDir, "Applications"))
	}
	dirs = append(dirs, "/System/Applications", "/System/Applications/Utilities")

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if strings.ToLower(e.Name()) == want {
				return filepath.Join(dir, e.Name())
			}
		}
	}
	return ""
}

func inspectAppBundle(ctx context.Context, appPath string) AppOrigin {
	app := AppOrigin{
		Name: strings.TrimSuffix(filepath.Base(appPath), ".app"),
		Path: appPath,
	}

	// 1. Read Bundle ID & Version from Contents/Info.plist
	app.BundleID, app.Version = readAppInfoPlist(ctx, filepath.Join(appPath, "Contents", "Info.plist"))

	// 2. Check Mac App Store receipt
	hasMASReceipt := false
	if _, err := os.Stat(filepath.Join(appPath, "Contents", "_MASReceipt", "receipt")); err == nil {
		hasMASReceipt = true
	}

	// 3. Check Homebrew Caskroom
	app.BrewCask = detectAppBrewCask(appPath, app.Name)

	// 4. Check pkgutil --file-info and /Library/Receipts/InstallHistory.plist
	app.PkgID = readPkgUtilFileInfo(ctx, appPath)
	histProc, histSummary := matchInstallHistory(app.Name, app.BundleID, app.PkgID)
	app.InstallHist = histSummary

	// 5. Check Spotlight kMDItemWhereFroms (DMG / direct download URLs)
	app.WhereFroms = readWhereFroms(ctx, appPath)

	// 6. Check codesign authority
	app.Authority = readCodesignAuthority(ctx, appPath)

	// Determine concise installer summary
	switch {
	case strings.HasPrefix(appPath, "/System/"):
		app.Installer = "macOS Built-in System App"
	case app.BrewCask != "":
		app.Installer = "Homebrew Cask (" + app.BrewCask + ")"
	case hasMASReceipt || strings.Contains(app.Authority, "Apple Mac OS Application Signing"):
		app.Installer = "Mac App Store"
	case app.PkgID != "" || histProc != "":
		if histProc != "" {
			app.Installer = fmt.Sprintf("macOS Package Installer (.pkg via %s)", histProc)
		} else {
			app.Installer = "macOS Package Installer (.pkg)"
		}
	case len(app.WhereFroms) > 0:
		app.Installer = "Direct Download (DMG/ZIP)"
	case strings.HasPrefix(app.Authority, "Developer ID Application:"):
		app.Installer = "Direct Developer Download (notarized/Developer ID; not Brew Cask or App Store)"
	default:
		app.Installer = "Manual / Unknown (not Brew Cask, App Store, or .pkg receipt)"
	}

	return app
}

var (
	reBundleID = regexp.MustCompile(`<key>CFBundleIdentifier</key>\s*<string>([^<]+)</string>`)
	reShortVer = regexp.MustCompile(`<key>CFBundleShortVersionString</key>\s*<string>([^<]+)</string>`)
)

func readAppInfoPlist(ctx context.Context, plistPath string) (string, string) {
	tctx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()
	// plutil converts both binary and XML plists to XML on stdout
	out, err := exec.CommandContext(tctx, "plutil", "-convert", "xml1", "-o", "-", plistPath).Output()
	if err != nil {
		data, rErr := os.ReadFile(plistPath)
		if rErr != nil {
			return "", ""
		}
		out = data
	}
	xml := string(out)
	var id, ver string
	if m := reBundleID.FindStringSubmatch(xml); len(m) == 2 {
		id = strings.TrimSpace(m[1])
	}
	if m := reShortVer.FindStringSubmatch(xml); len(m) == 2 {
		ver = strings.TrimSpace(m[1])
	}
	return id, ver
}

func detectAppBrewCask(appPath, appName string) string {
	if realPath, err := filepath.EvalSymlinks(appPath); err == nil {
		if b, ok := detectBrewOrigin(realPath); ok && b.Kind == "cask" {
			return b.Package
		}
	}
	// Check Caskroom directories for a matching cask name (e.g. "1password", "google-chrome", "ghostty")
	norm := strings.ToLower(strings.ReplaceAll(appName, " ", "-"))
	normCompact := strings.ToLower(strings.ReplaceAll(appName, " ", ""))
	for _, caskroom := range []string{"/opt/homebrew/Caskroom", "/usr/local/Caskroom"} {
		entries, err := os.ReadDir(caskroom)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			c := strings.ToLower(e.Name())
			if c == norm || c == normCompact {
				return e.Name()
			}
		}
	}
	return ""
}

func readPkgUtilFileInfo(ctx context.Context, appPath string) string {
	tctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(tctx, "pkgutil", "--file-info", appPath).Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "pkgid:") {
			val := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "pkgid:"))
			if val != "" && val != "(null)" {
				return val
			}
		}
	}
	return ""
}

var (
	reHistDict    = regexp.MustCompile(`(?s)<dict>(.*?)</dict>`)
	reHistDate    = regexp.MustCompile(`<key>date</key>\s*<date>([^<]+)</date>`)
	reHistName    = regexp.MustCompile(`<key>displayName</key>\s*<string>([^<]+)</string>`)
	reHistVer     = regexp.MustCompile(`<key>displayVersion</key>\s*<string>([^<]*)</string>`)
	reHistProc    = regexp.MustCompile(`<key>processName</key>\s*<string>([^<]+)</string>`)
	reHistPkgIDs  = regexp.MustCompile(`(?s)<key>packageIdentifiers</key>\s*<array>(.*?)</array>`)
)

func matchInstallHistory(appName, bundleID, pkgID string) (string, string) {
	data, err := os.ReadFile("/Library/Receipts/InstallHistory.plist")
	if err != nil {
		return "", ""
	}
	return parseInstallHistoryMatch(string(data), appName, bundleID, pkgID)
}

func parseInstallHistoryMatch(xml, appName, bundleID, pkgID string) (string, string) {
	nameLower := strings.ToLower(strings.TrimSpace(appName))
	bundleLower := strings.ToLower(strings.TrimSpace(bundleID))
	pkgLower := strings.ToLower(strings.TrimSpace(pkgID))

	dicts := reHistDict.FindAllStringSubmatch(xml, -1)
	var lastProc, lastSummary string
	for _, d := range dicts {
		body := d[1]
		nm := reHistName.FindStringSubmatch(body)
		if len(nm) != 2 {
			continue
		}
		dispName := strings.TrimSpace(nm[1])
		dispLower := strings.ToLower(dispName)
		pkgBlock := ""
		if pm := reHistPkgIDs.FindStringSubmatch(body); len(pm) == 2 {
			pkgBlock = strings.ToLower(pm[1])
		}

		matched := false
		if pkgLower != "" && strings.Contains(pkgBlock, pkgLower) {
			matched = true
		} else if bundleLower != "" && strings.Contains(pkgBlock, bundleLower) {
			matched = true
		} else if nameLower != "" && (dispLower == nameLower || strings.HasPrefix(dispLower, nameLower+" ")) {
			matched = true
		}
		if !matched {
			continue
		}

		proc := ""
		if pm := reHistProc.FindStringSubmatch(body); len(pm) == 2 {
			proc = strings.TrimSpace(pm[1])
		}
		ver := ""
		if vm := reHistVer.FindStringSubmatch(body); len(vm) == 2 {
			ver = strings.TrimSpace(vm[1])
		}
		dateStr := ""
		if dm := reHistDate.FindStringSubmatch(body); len(dm) == 2 {
			if t, err := time.Parse(time.RFC3339, strings.TrimSpace(dm[1])); err == nil {
				dateStr = t.Local().Format("2006-01-02")
			}
		}

		summary := dispName
		if ver != "" {
			summary += " " + ver
		}
		if proc != "" {
			summary += " via " + proc
		}
		if dateStr != "" {
			summary += " (" + dateStr + ")"
		}
		lastProc = proc
		lastSummary = summary
	}
	return lastProc, lastSummary
}

func readWhereFroms(ctx context.Context, appPath string) []string {
	tctx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(tctx, "mdls", "-name", "kMDItemWhereFroms", appPath).Output()
	if err != nil {
		return nil
	}
	var urls []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, `"`) {
			val := strings.Trim(strings.TrimSuffix(line, ","), `"`)
			if val != "" {
				urls = append(urls, val)
			}
		}
	}
	return urls
}

func readCodesignAuthority(ctx context.Context, appPath string) string {
	tctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	// codesign prints metadata to stderr
	out, _ := exec.CommandContext(tctx, "codesign", "-dv", appPath).CombinedOutput()
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "Authority=") {
			return strings.TrimSpace(strings.TrimPrefix(line, "Authority="))
		}
	}
	return ""
}
