package locate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParsePortTarget(t *testing.T) {
	tests := []struct {
		input     string
		wantProto string
		wantPort  string
		wantOK    bool
	}{
		{":8080", "", "8080", true},
		{"8080", "", "8080", true},
		{"tcp:8080", "tcp", "8080", true},
		{"TCP:443", "tcp", "443", true},
		{"udp:53", "udp", "53", true},
		{"UDP:5353", "udp", "5353", true},
		{"1", "", "1", true},
		{"65535", "", "65535", true},
		{"0", "", "", false},
		{"65536", "", "", false},
		{"-1", "", "", false},
		{":", "", "", false},
		{"tcp:", "", "", false},
		{"http:80", "", "", false},
		{"ls", "", "", false},
		{"", "", "", false},
	}

	for _, tc := range tests {
		proto, port, ok := ParsePortTarget(tc.input)
		if proto != tc.wantProto || port != tc.wantPort || ok != tc.wantOK {
			t.Errorf("ParsePortTarget(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.input, proto, port, ok, tc.wantProto, tc.wantPort, tc.wantOK)
		}
	}
}

func TestIsEnvTarget(t *testing.T) {
	environ := []string{"PATH=/usr/bin", "my_custom_var=1", "HOME=/tmp"}
	tests := []struct {
		target string
		want   bool
	}{
		{"PATH", true},
		{"my_custom_var", true},
		{"MY_UNSET_VAR", true},
		{"GOPATH", true},
		{"X1", true},
		{"ls", false},
		{"A", false},
		{"8080", false},
		{"FooBar", false},
		{"", false},
	}

	for _, tc := range tests {
		got := IsEnvTarget(tc.target, environ)
		if got != tc.want {
			t.Errorf("IsEnvTarget(%q) = %v, want %v", tc.target, got, tc.want)
		}
	}
}

func TestIsSensitiveEnvName(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"OPENAI_API_KEY", true},
		{"AWS_SECRET_ACCESS_KEY", true},
		{"GITHUB_TOKEN", true},
		{"DB_PASSWORD", true},
		{"OAUTH_CLIENT", true},
		{"GOOGLE_CREDENTIALS", true},
		{"SSH_PRIVATE_PEM", true},
		{"APP_COOKIE_NAME", true},
		{"SESSION_ID", true},
		{"JWT_ISSUER", true},
		{"BEARER_HEADER", true},
		{"STRIPE_API_ENDPOINT", true},
		{"TLS_CERT_PATH", true},
		{"HASH_SALT", true},
		{"WEBHOOK_SIGNING", true},
		{"PATH", false},
		{"HOME", false},
		{"EDITOR", false},
		{"GOPATH", false},
	}

	for _, tc := range tests {
		if got := IsSensitiveEnvName(tc.name); got != tc.want {
			t.Errorf("IsSensitiveEnvName(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestDetectBrewOrigin(t *testing.T) {
	tests := []struct {
		path     string
		wantOK   bool
		wantKind string
		wantPkg  string
		wantVer  string
	}{
		{"/opt/homebrew/Cellar/ripgrep/14.1.0/bin/rg", true, "formula", "ripgrep", "14.1.0"},
		{"/usr/local/Cellar/jq/1.7.1/bin/jq", true, "formula", "jq", "1.7.1"},
		{"/opt/homebrew/Caskroom/docker/4.30.0/bin/docker", true, "cask", "docker", "4.30.0"},
		{"/opt/homebrew/opt/python@3.12/bin/python3", true, "formula", "python@3.12", ""},
		{"/usr/bin/ls", false, "", "", ""},
	}

	for _, tc := range tests {
		got, ok := detectBrewOrigin(tc.path)
		if ok != tc.wantOK || got.Kind != tc.wantKind || got.Package != tc.wantPkg || got.Version != tc.wantVer {
			t.Errorf("detectBrewOrigin(%q) = (%+v, %v), want (kind=%q pkg=%q ver=%q, %v)",
				tc.path, got, ok, tc.wantKind, tc.wantPkg, tc.wantVer, tc.wantOK)
		}
	}
}

func TestProbePathShadowingAndSymlink(t *testing.T) {
	tmp := t.TempDir()
	dir1 := filepath.Join(tmp, "bin1")
	dir2 := filepath.Join(tmp, "bin2")
	realDir := filepath.Join(tmp, "real")
	for _, d := range []string{dir1, dir2, realDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	realBin := filepath.Join(realDir, "mytool")
	if err := os.WriteFile(realBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	linkBin := filepath.Join(dir1, "mytool")
	if err := os.Symlink(realBin, linkBin); err != nil {
		t.Fatal(err)
	}
	shadowBin := filepath.Join(dir2, "mytool")
	if err := os.WriteFile(shadowBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Non-executable file should be ignored.
	nonExecDir := filepath.Join(tmp, "bin3")
	if err := os.MkdirAll(nonExecDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nonExecDir, "mytool"), []byte("text"), 0o644); err != nil {
		t.Fatal(err)
	}

	pathEnv := strings.Join([]string{dir1, dir1, dir2, nonExecDir}, string(os.PathListSeparator))
	matches, _ := probePath("mytool", pathEnv)
	if len(matches) != 2 {
		t.Fatalf("got %d matches, want 2: %+v", len(matches), matches)
	}
	if matches[0].Path != linkBin || matches[0].Shadowed {
		t.Errorf("first match = %+v, want path %q and Shadowed=false", matches[0], linkBin)
	}
	evalReal, _ := filepath.EvalSymlinks(realBin)
	if matches[0].RealPath != evalReal {
		t.Errorf("first match RealPath = %q, want %q", matches[0].RealPath, evalReal)
	}
	if matches[1].Path != shadowBin || !matches[1].Shadowed {
		t.Errorf("second match = %+v, want path %q and Shadowed=true", matches[1], shadowBin)
	}
}

func TestProbeShellDefinitions(t *testing.T) {
	home := t.TempDir()
	zshD := filepath.Join(home, ".zsh.d")
	zfuncs := filepath.Join(home, ".zfuncs")
	if err := os.MkdirAll(zshD, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(zfuncs, 0o755); err != nil {
		t.Fatal(err)
	}

	zshrc := "# alias ll='ignored'\nalias ll='eza -la'\n"
	if err := os.WriteFile(filepath.Join(home, ".zshrc"), []byte(zshrc), 0o644); err != nil {
		t.Fatal(err)
	}
	fnFile := "# helper\nmkcd() {\n  mkdir -p \"$1\" && cd \"$1\"\n}\n"
	if err := os.WriteFile(filepath.Join(zshD, "helpers.zsh"), []byte(fnFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(zfuncs, "autoloaded"), []byte("echo hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Alias match
	aliasInfo := probeShell("ll", home, "ll is an alias for eza -la")
	if aliasInfo == nil || aliasInfo.Kind != "alias" || len(aliasInfo.Origins) != 1 {
		t.Fatalf("alias probe got %+v", aliasInfo)
	}
	if aliasInfo.Origins[0].Line != 2 {
		t.Errorf("alias line = %d, want 2", aliasInfo.Origins[0].Line)
	}

	// Function in ~/.zsh.d
	fnInfo := probeShell("mkcd", home, "mkcd is a shell function")
	if fnInfo == nil || fnInfo.Kind != "func" || len(fnInfo.Origins) != 1 {
		t.Fatalf("func probe got %+v", fnInfo)
	}
	if fnInfo.Origins[0].Line != 2 {
		t.Errorf("func line = %d, want 2", fnInfo.Origins[0].Line)
	}

	// Autoloaded function in ~/.zfuncs
	autoInfo := probeShell("autoloaded", home, "")
	if autoInfo == nil || len(autoInfo.Origins) != 1 || autoInfo.Origins[0].Kind != "func" {
		t.Fatalf("zfuncs probe got %+v", autoInfo)
	}
}

func TestProbeEnvRedactionAndOrigins(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()

	zshenv := "export EDITOR=nvim\nexport GITHUB_TOKEN=ghp_supersecret123\n"
	if err := os.WriteFile(filepath.Join(home, ".zshenv"), []byte(zshenv), 0o644); err != nil {
		t.Fatal(err)
	}
	dotenv := "GITHUB_TOKEN=ghp_localoverride\n"
	if err := os.WriteFile(filepath.Join(work, ".env"), []byte(dotenv), 0o644); err != nil {
		t.Fatal(err)
	}

	environ := []string{"EDITOR=nvim", "GITHUB_TOKEN=ghp_supersecret123"}

	// Non-sensitive env var
	ed := probeEnv("EDITOR", home, work, environ)
	if ed == nil || !ed.Set || ed.Redacted || ed.Value != "nvim" || len(ed.Origins) != 1 {
		t.Fatalf("EDITOR probe got %+v", ed)
	}

	// Sensitive env var must be strictly redacted in value and snippets
	tok := probeEnv("GITHUB_TOKEN", home, work, environ)
	if tok == nil || !tok.Set || !tok.Redacted {
		t.Fatalf("GITHUB_TOKEN probe got %+v", tok)
	}
	if tok.Value != "" {
		t.Errorf("sensitive Value leaked: %q", tok.Value)
	}
	if len(tok.Origins) != 2 {
		t.Fatalf("expected 2 origins for GITHUB_TOKEN, got %d", len(tok.Origins))
	}
	for _, o := range tok.Origins {
		if strings.Contains(o.Snippet, "ghp_") {
			t.Errorf("sensitive snippet leaked secret: %q", o.Snippet)
		}
	}
}

func TestProbeServicesAndConfigs(t *testing.T) {
	home := t.TempDir()
	laDir := filepath.Join(home, "Library", "LaunchAgents")
	brewEtc := filepath.Join(home, "brew_etc")
	xdgDir := filepath.Join(home, ".config", "redis")
	for _, d := range []string{laDir, brewEtc, xdgDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(laDir, "homebrew.mxcl.redis.plist"), []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(brewEtc, "redis.conf"), []byte("port 6379\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".rediscli_history"), []byte("ping\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	svcDirs := []ServiceDir{
		{Path: laDir, Scope: "LaunchAgent (user)", Kind: "service"},
		{Path: brewEtc, Scope: "Homebrew", Kind: "config"},
	}

	services, configs := probeServicesAndConfigs("redis", home, svcDirs)
	if len(services) != 1 {
		t.Fatalf("got %d services, want 1: %+v", len(services), services)
	}
	if len(configs) != 3 {
		t.Fatalf("got %d configs, want 3: %+v", len(configs), configs)
	}
}

func TestProbePortMocked(t *testing.T) {
	home := t.TempDir()
	laDir := filepath.Join(home, "Library", "LaunchAgents")
	if err := os.MkdirAll(laDir, 0o755); err != nil {
		t.Fatal(err)
	}
	plistPath := filepath.Join(laDir, "homebrew.mxcl.redis.plist")
	if err := os.WriteFile(plistPath, []byte("<string>/opt/homebrew/Cellar/redis/7.2.4/bin/redis-server</string>"), 0o644); err != nil {
		t.Fatal(err)
	}

	mockRun := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "lsof" {
			return []byte(strings.Join([]string{
				"COMMAND     PID      USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME",
				"redis-ser 12345 testuser    6u  IPv4 0x1234567890abcdef      0t0  TCP 127.0.0.1:6379 (LISTEN)",
				"redis-ser 12345 testuser    6u  IPv4 0x1234567890abcdef      0t0  TCP 127.0.0.1:6379 (LISTEN)",
			}, "\n")), nil
		}
		if name == "ps" {
			return []byte("/opt/homebrew/Cellar/redis/7.2.4/bin/redis-server\n"), nil
		}
		return nil, nil
	}

	res := Run(context.Background(), ":6379", Options{
		HomeDir: home,
		Environ: []string{},
		ServiceDirs: []ServiceDir{
			{Path: laDir, Scope: "LaunchAgent (user)", Kind: "service"},
		},
		RunCmd: mockRun,
	})

	if len(res.Ports) != 1 {
		t.Fatalf("got %d port matches, want 1: %+v", len(res.Ports), res.Ports)
	}
	pm := res.Ports[0]
	if pm.PID != 12345 || pm.Protocol != "TCP" || pm.BrewPkg != "redis" {
		t.Errorf("unexpected port match: %+v", pm)
	}
	if len(pm.Services) != 1 || pm.Services[0] != plistPath {
		t.Errorf("expected cross-referenced plist %q, got %+v", plistPath, pm.Services)
	}
}

func TestParseInstallHistoryMatch(t *testing.T) {
	xml := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array>
<dict>
	<key>date</key><date>2026-05-10T14:00:00Z</date>
	<key>displayName</key><string>DemoApp</string>
	<key>displayVersion</key><string>3.2.1</string>
	<key>packageIdentifiers</key><array><string>com.example.DemoApp</string></array>
	<key>processName</key><string>Installer</string>
</dict>
</array></plist>`
	proc, summary := parseInstallHistoryMatch(xml, "DemoApp", "com.example.DemoApp", "")
	if proc != "Installer" {
		t.Errorf("got proc %q, want Installer", proc)
	}
	if !strings.Contains(summary, "DemoApp 3.2.1 via Installer") {
		t.Errorf("unexpected summary %q", summary)
	}
}
