package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/msjurset/swhere/internal/locate"
)

func TestRunVersionAndCompletions(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantCode int
		wantOut  string
		wantErr  string
	}{
		{"version", []string{"-version"}, 0, "swhere " + version, ""},
		{"zsh completion", []string{"-completion", "zsh"}, 0, "#compdef swhere", ""},
		{"bash completion", []string{"-completion", "bash"}, 0, "complete -F _swhere swhere", ""},
		{"invalid shell", []string{"-completion", "fish"}, 2, "", "unsupported shell"},
		{"no args", []string{}, 2, "", "Usage:"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := run(tc.args, &out, &errBuf)
			if code != tc.wantCode {
				t.Errorf("run(%v) code = %d, want %d (stderr: %s)", tc.args, code, tc.wantCode, errBuf.String())
			}
			if tc.wantOut != "" && !strings.Contains(out.String(), tc.wantOut) {
				t.Errorf("stdout = %q, want substring %q", out.String(), tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(errBuf.String(), tc.wantErr) {
				t.Errorf("stderr = %q, want substring %q", errBuf.String(), tc.wantErr)
			}
		})
	}
}

func TestRunJSONOutput(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"-json", "PATH"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("run(-json PATH) code = %d, stderr = %s", code, errBuf.String())
	}
	var res locate.Result
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out.String())
	}
	if res.Target != "PATH" || res.Env == nil || !res.Env.Set {
		t.Errorf("unexpected JSON result: %+v", res)
	}
}

func TestRenderTagsAndRedaction(t *testing.T) {
	res := locate.Result{
		Target:    "demo",
		ElapsedMs: 3,
		Paths: []locate.PathMatch{
			{Path: "/opt/homebrew/bin/demo", RealPath: "/opt/homebrew/Cellar/demo/1.0/bin/demo"},
			{Path: "/usr/local/bin/demo", Shadowed: true},
		},
		Brew: []locate.BrewOrigin{
			{Kind: "formula", Package: "demo", Version: "1.0", Path: "/opt/homebrew/Cellar/demo/1.0"},
		},
		Shell: &locate.ShellInfo{
			Kind:    "alias",
			Summary: "demo is an alias for demo --color",
			Origins: []locate.ShellOrigin{
				{Kind: "alias", File: "/Users/test/.aliases", Line: 10, Snippet: "alias demo='demo --color'"},
			},
		},
		Env: &locate.EnvInfo{
			Name:     "DEMO_API_KEY",
			Set:      true,
			Redacted: true,
		},
		Services: []locate.ServiceMatch{
			{Scope: "LaunchAgent (user)", Path: "/Users/test/Library/LaunchAgents/com.demo.plist"},
		},
		Configs: []locate.ConfigMatch{
			{Scope: "xdg", Path: "/Users/test/.config/demo", IsDir: true},
		},
	}

	var out, errBuf bytes.Buffer
	ok := render(&out, &errBuf, res, newPalette(false), true)
	if !ok {
		t.Fatalf("render returned false")
	}

	got := out.String()
	for _, want := range []string{
		"[alias]",
		"[path]",
		"(shadowed)",
		"[brew]",
		"[env]",
		"(set, redacted)",
		"[service]",
		"[config]",
		"[time]",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("rendered output missing %q:\n%s", want, got)
		}
	}
}
