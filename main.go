package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/msjurset/swhere/internal/locate"
)

var version = "0.2.0"

type palette struct {
	reset   string
	cyan    string
	green   string
	yellow  string
	blue    string
	magenta string
	red     string
	dim     string
}

func newPalette(useColor bool) palette {
	if !useColor {
		return palette{}
	}
	return palette{
		reset:   "\033[0m",
		cyan:    "\033[36m",
		green:   "\033[32m",
		yellow:  "\033[33m",
		blue:    "\033[34m",
		magenta: "\033[35m",
		red:     "\033[31m",
		dim:     "\033[2m",
	}
}

func shouldUseColor(f *os.File) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func isPipedStdin(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) == 0
}

func readTargetsFromReader(r io.Reader) []string {
	var targets []string
	scanner := bufio.NewScanner(io.LimitReader(r, 64*1024))
	for scanner.Scan() {
		for _, tok := range strings.Fields(scanner.Text()) {
			tok = strings.TrimSpace(tok)
			if tok != "" {
				targets = append(targets, tok)
			}
		}
	}
	return targets
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("swhere", flag.ContinueOnError)
	fs.SetOutput(stderr)

	jsonOut := fs.Bool("json", false, "output structured JSON")
	runAll := fs.Bool("all", false, "run all probes regardless of target type")
	verbose := fs.Bool("v", false, "show verbose output including probe timing")
	compShell := fs.String("completion", "", "print shell completion script (zsh or bash)")
	showVer := fs.Bool("version", false, "print version and exit")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: %s [-json] [-all] [-v] [-completion zsh|bash] [-version] <target> [target...]\n", filepath.Base(os.Args[0]))
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	if *showVer {
		fmt.Fprintf(stdout, "swhere %s\n", version)
		return 0
	}

	if *compShell != "" {
		return printCompletion(*compShell, stdout, stderr)
	}

	targets := fs.Args()
	if len(targets) == 0 && isPipedStdin(os.Stdin) {
		targets = readTargetsFromReader(os.Stdin)
	}
	if len(targets) == 0 {
		fs.Usage()
		return 2
	}

	useColor := false
	if f, ok := stdout.(*os.File); ok {
		useColor = shouldUseColor(f)
	}
	pal := newPalette(useColor)

	opts := locate.Options{
		All:     *runAll,
		Verbose: *verbose,
	}

	var results []locate.Result
	exitCode := 0

	for i, target := range targets {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		res := locate.Run(ctx, target, opts)
		cancel()

		if *jsonOut {
			results = append(results, res)
			if !res.Found() {
				exitCode = 1
			}
			continue
		}

		if i > 0 {
			fmt.Fprintln(stdout)
		}
		if len(targets) > 1 {
			fmt.Fprintf(stdout, "%s=== %s ===%s\n", pal.dim, target, pal.reset)
		}
		if !render(stdout, stderr, res, pal, *verbose) {
			exitCode = 1
		}
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if len(results) == 1 {
			_ = enc.Encode(results[0])
		} else {
			_ = enc.Encode(results)
		}
	}

	return exitCode
}

func tagPrefix(p palette, color, tag string) string {
	raw := "[" + tag + "]"
	pad := ""
	if len(raw) < 10 {
		pad = strings.Repeat(" ", 10-len(raw))
	} else {
		pad = " "
	}
	return color + raw + p.reset + pad
}

func render(stdout, stderr io.Writer, r locate.Result, p palette, verbose bool) bool {
	if !r.Found() {
		fmt.Fprintf(stderr, "%s: not found\n", r.Target)
		return false
	}

	for _, pm := range r.Ports {
		line := fmt.Sprintf("%s %s  %s %s(pid %d, user %s)%s",
			pm.Protocol, pm.Address, pm.Command, p.dim, pm.PID, pm.User, p.reset)
		if pm.ExecPath != "" {
			line += fmt.Sprintf(" %s-> %s%s", p.dim, pm.ExecPath, p.reset)
		}
		fmt.Fprintf(stdout, "%s%s\n", tagPrefix(p, p.red, "port"), line)
		if pm.BrewPkg != "" {
			fmt.Fprintf(stdout, "%sformula %s\n", tagPrefix(p, p.yellow, "brew"), pm.BrewPkg)
		}
		for _, svc := range pm.Services {
			fmt.Fprintf(stdout, "%s%s\n", tagPrefix(p, p.magenta, "service"), svc)
		}
	}

	if r.Shell != nil {
		if r.Shell.Summary != "" {
			tag := r.Shell.Kind
			col := p.blue
			if tag == "alias" {
				col = p.green
			} else if tag == "" || tag == "builtin" {
				tag = "func"
			}
			fmt.Fprintf(stdout, "%s%s\n", tagPrefix(p, col, tag), r.Shell.Summary)
		}
		for _, orig := range r.Shell.Origins {
			col := p.blue
			if orig.Kind == "alias" {
				col = p.green
			}
			loc := fmt.Sprintf("%s:%d", orig.File, orig.Line)
			if orig.Snippet != "" {
				fmt.Fprintf(stdout, "%s%s  %s%s%s\n", tagPrefix(p, col, orig.Kind), loc, p.dim, orig.Snippet, p.reset)
			} else {
				fmt.Fprintf(stdout, "%s%s\n", tagPrefix(p, col, orig.Kind), loc)
			}
		}
	}

	for _, app := range r.Apps {
		ver := ""
		if app.Version != "" {
			ver = " " + app.Version
		}
		idPart := ""
		if app.BundleID != "" {
			idPart = fmt.Sprintf(" %s(%s)%s", p.dim, app.BundleID, p.reset)
		}
		fmt.Fprintf(stdout, "%s%s%s%s\n", tagPrefix(p, p.cyan, "app"), app.Path, ver, idPart)
		fmt.Fprintf(stdout, "%s%s\n", tagPrefix(p, p.green, "install"), app.Installer)
		if app.Authority != "" {
			fmt.Fprintf(stdout, "%s%s\n", tagPrefix(p, p.dim, "signed"), app.Authority)
		}
		if app.PkgID != "" {
			fmt.Fprintf(stdout, "%s%s\n", tagPrefix(p, p.yellow, "pkg"), app.PkgID)
		}
		if app.InstallHist != "" {
			fmt.Fprintf(stdout, "%s%s\n", tagPrefix(p, p.yellow, "receipt"), app.InstallHist)
		}
		for _, u := range app.WhereFroms {
			fmt.Fprintf(stdout, "%s%s\n", tagPrefix(p, p.blue, "from"), u)
		}
	}

	for _, pm := range r.Paths {
		loc := pm.Path
		if pm.RealPath != "" && pm.RealPath != pm.Path {
			loc = fmt.Sprintf("%s %s-> %s%s", pm.Path, p.dim, pm.RealPath, p.reset)
		}
		if pm.Shadowed {
			loc += fmt.Sprintf(" %s(shadowed)%s", p.yellow, p.reset)
		}
		fmt.Fprintf(stdout, "%s%s\n", tagPrefix(p, p.cyan, "path"), loc)
	}

	for _, b := range r.Brew {
		desc := fmt.Sprintf("%s %s", b.Kind, b.Package)
		if b.Version != "" {
			desc += " " + b.Version
		}
		fmt.Fprintf(stdout, "%s%s %s(%s)%s\n", tagPrefix(p, p.yellow, "brew"), desc, p.dim, b.Path, p.reset)
	}

	if r.Env != nil {
		if r.Env.Set {
			if r.Env.Redacted {
				fmt.Fprintf(stdout, "%s%s=%s(set, redacted)%s\n", tagPrefix(p, p.yellow, "env"), r.Env.Name, p.dim, p.reset)
			} else {
				val := r.Env.Value
				if !verbose && len(val) > 120 {
					val = val[:117] + "..."
				}
				fmt.Fprintf(stdout, "%s%s=%s\n", tagPrefix(p, p.yellow, "env"), r.Env.Name, val)
			}
		} else {
			fmt.Fprintf(stdout, "%s%s %s(unset in current env)%s\n", tagPrefix(p, p.yellow, "env"), r.Env.Name, p.dim, p.reset)
		}
		for _, orig := range r.Env.Origins {
			loc := fmt.Sprintf("%s:%d", orig.File, orig.Line)
			if orig.Snippet != "" {
				fmt.Fprintf(stdout, "%s%s  %s%s%s\n", tagPrefix(p, p.yellow, "env"), loc, p.dim, orig.Snippet, p.reset)
			} else {
				fmt.Fprintf(stdout, "%s%s\n", tagPrefix(p, p.yellow, "env"), loc)
			}
		}
	}

	for _, svc := range r.Services {
		fmt.Fprintf(stdout, "%s%s %s(%s)%s\n", tagPrefix(p, p.magenta, "service"), svc.Path, p.dim, svc.Scope, p.reset)
	}

	for _, cfg := range r.Configs {
		displayPath := cfg.Path
		if cfg.IsDir {
			displayPath += string(os.PathSeparator)
		}
		fmt.Fprintf(stdout, "%s%s %s(%s)%s\n", tagPrefix(p, p.blue, "config"), displayPath, p.dim, cfg.Scope, p.reset)
	}

	if verbose {
		fmt.Fprintf(stdout, "%s%dms\n", tagPrefix(p, p.dim, "time"), r.ElapsedMs)
	}

	return true
}
