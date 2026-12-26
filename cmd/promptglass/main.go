// Command ai-check is the scanner a person runs by hand (internal/scanner). It is no module of the agent: the agent
// never delivers it. ../../README.md, "The scanner", documents it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/PromptGlass/scanner/internal/aitools"
	"github.com/PromptGlass/scanner/internal/scanner"
)

// The name people start it by, its version and the page about its maker, set by the build
// (-ldflags "-X main.name=… -X main.version=… -X main.about=…").
var (
	name    = "ai-check"
	version = "dev"
	about   = ""
)

const (
	exitOK       = 0
	exitProblems = 1
	exitFailed   = 2
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	sys := aitools.NewSystem()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, sys, scanner.OSV{Client: sys.HTTPClient(), Base: "https://api.osv.dev"}))
}

const usage = `Usage: %[1]s scan [options]

Lists the AI coding tools, MCP servers, skills and hooks set up on this computer
and what is known to be wrong with them. It changes nothing and starts no MCP
server. The names and versions of public packages are looked up at osv.dev.

Options:
  --offline         ask nobody: nothing leaves this computer
  --json            write the report as JSON
  --dir PATH        also look for projects in this folder (may be repeated)
  --fail-on LEVEL   end with exit code 1 on a problem of this level or worse:
                    critical, high (default), medium, low or never

Exit codes: 0 nothing at that level, 1 a problem, 2 the scan or the lookup failed.
`

type dirs []string

func (d *dirs) String() string     { return strings.Join(*d, ", ") }
func (d *dirs) Set(s string) error { *d = append(*d, s); return nil }

func run(ctx context.Context, args []string, out, errOut io.Writer, sys aitools.System, osv scanner.OSV) int {
	cmd := "help"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "scan":
	case "version", "--version":
		fmt.Fprintln(out, name, version)
		return exitOK
	case "help", "--help", "-h":
		fmt.Fprintf(out, usage, name)
		return exitOK
	default:
		fmt.Fprintf(errOut, usage, name)
		return exitFailed
	}
	var d dirs
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.Usage = func() { fmt.Fprintf(errOut, usage, name) }
	offline, asJSON, failOn := fs.Bool("offline", false, ""), fs.Bool("json", false, ""), fs.String("fail-on", scanner.LevelHigh, "")
	fs.Var(&d, "dir", "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitFailed
	}
	if fs.NArg() > 0 || *failOn != "never" && !slices.Contains(scanner.Levels, *failOn) {
		fs.Usage()
		return exitFailed
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	r, err := scanner.Scan(ctx, sys, runtime.GOOS, scanner.Options{Offline: *offline, Dirs: d, Name: name, Version: version}, osv)
	if err != nil {
		fmt.Fprintln(errOut, name+": the scan did not finish:", err)
		return exitFailed
	}
	write := r.WriteText
	if *asJSON {
		write = r.WriteJSON
	}
	if err := write(out); err != nil {
		return exitFailed
	}
	if about != "" && !*asJSON {
		fmt.Fprintf(out, "\nTo check every device of a company: %s\n", about)
	}
	switch {
	case r.Exceeds(*failOn):
		return exitProblems
	case r.LookupError != "":
		return exitFailed
	}
	return exitOK
}
