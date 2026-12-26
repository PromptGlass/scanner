// Package aitools is the governance of AI coding tools on a device: the MCP servers their configuration files
// name, the tools those servers publish (with a check of every definition for tool poisoning), the skills,
// plugins, commands, subagents, hooks and rules installed for them (with a check of their content), and AI agents
// configured in an unsafe way. Two module programs are built on it (cmd/ai-tools, cmd/ai-scan); README.md documents
// their records.
//
// Probe and parse are separate. Everything that touches the operating system goes through [System]; the scanners
// and parsers are pure functions over what it returns, so they run unchanged against the fake in the tests, for
// any target operating system, on any developer machine.
package aitools

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// System is every way this package touches the operating system.
//
// Something that is not on this machine (a program, a file, a directory) is an error that errors.Is reports as
// fs.ErrNotExist: the scanners tell "not here" from "failed" by it.
type System interface {
	// ReadFile returns a regular file of at most max bytes. It never blocks on a pipe or a device and never
	// returns part of a larger file.
	ReadFile(path string, max int64) ([]byte, error)
	// ReadDir lists a directory, sorted by name, without following links.
	ReadDir(path string) ([]DirEntry, error)
	// Stat describes what a path leads to, following links.
	Stat(path string) (FileInfo, error)
	// WriteFile replaces a file in one step. It is used for the module's own state files only.
	WriteFile(path string, data []byte) error
	// Home is the home directory of the user the module runs as, and User that user's account name.
	Home() string
	User() string
	// Env is one variable of the module's own environment.
	Env(name string) string
	// Identity says who the module runs as.
	Identity() Identity
	// Run executes one program of the table in programs.go and returns its standard output. extra is the
	// arguments the table leaves open for that program; anything else is refused.
	Run(ctx context.Context, name string, extra ...string) ([]byte, error)
	// ProcessCommandLines lists the command lines (split into arguments) of the processes that run as the same
	// account as the module. Windows only: elsewhere it is an error that is fs.ErrNotExist (Linux reads /proc,
	// macOS and AIX run ps).
	ProcessCommandLines() ([][]string, error)
	// Start starts a configured MCP server for the tool probe, in its own process group, with exactly the
	// environment given and its standard error discarded. It is the one place a command that is not in the
	// programs table is run; probe.go decides whether it may be (README.md, "What the probe starts").
	Start(ctx context.Context, l Launch) (Process, error)
	// HTTPClient is the client for remote MCP servers: TLS 1.3 only, redirects never followed.
	HTTPClient() *http.Client
	// Now is the time.
	Now() time.Time
}

// DirEntry is one name in a directory. Dir and Regular are about the entry itself: a link is neither.
type DirEntry struct {
	Name    string
	Dir     bool
	Regular bool
}

// FileInfo is what a path leads to.
type FileInfo struct {
	Size    int64
	Regular bool
	Dir     bool
	// Mode is the permission bits and UID the owner, where the operating system has them (not on Windows,
	// where UID is -1).
	Mode fs.FileMode
	UID  int
}

// Identity is the account the module runs as.
type Identity struct {
	// UID is the effective user id, -1 on Windows.
	UID int
	// Privileged is root, or LocalSystem on Windows. A privileged run never starts an MCP server.
	Privileged bool
}

// Launch is how a local MCP server is started.
type Launch struct {
	Program string
	Args    []string
	// Env is the whole environment, as "NAME=value": nothing of the module's own is added.
	Env []string
	Dir string
}

// Process is a started MCP server.
type Process interface {
	Stdin() io.Writer
	Stdout() io.Reader
	// Kill ends the server and everything it started, and waits for it. It may be called more than once.
	Kill()
}

var (
	errNotInTable = errors.New("program is not in the table")
	errTooLarge   = errors.New("larger than the module reads")
	errNotRegular = errors.New("not a regular file")
	errNotText    = errors.New("not UTF-8 text")
	errSyntax     = errors.New("not the format expected")
)

// absent reports whether err says the thing is not on this machine.
func absent(err error) bool { return errors.Is(err, fs.ErrNotExist) }

// reason turns an error into the short text sent in a summary record. It is one of a fixed set: the error's own
// text can hold a path with a user name in it, or part of a file.
func reason(err error) string {
	var exit interface{ ExitCode() int }
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	case errors.Is(err, errTooLarge):
		return "too large"
	case errors.Is(err, errNotRegular):
		return "not a regular file"
	case errors.Is(err, errNotText), errors.Is(err, errSyntax):
		return "not understood"
	case absent(err):
		return "not found"
	case errors.As(err, &exit):
		return "exit status " + strconv.Itoa(exit.ExitCode())
	}
	return "failed"
}

// ---- paths ----
//
// Paths are built for the operating system being scanned, not the one the code runs on, so the Windows scanners
// are tested on any machine.

// host is the machine being scanned: its System, its operating system and the user's home.
type host struct {
	sys  System
	goos string
	home string
}

func newHost(sys System, goos string) host { return host{sys: sys, goos: goos, home: sys.Home()} }

func (h host) sep() string {
	if h.goos == "windows" {
		return `\`
	}
	return "/"
}

// join joins path elements with the separator of the operating system.
func (h host) join(elem ...string) string {
	sep := h.sep()
	var parts []string
	for i, e := range elem {
		if h.goos == "windows" {
			e = strings.ReplaceAll(e, "/", `\`)
		}
		if i > 0 {
			e = strings.TrimLeft(e, sep)
		}
		if i < len(elem)-1 {
			e = strings.TrimRight(e, sep)
		}
		if e != "" || i == 0 {
			parts = append(parts, e)
		}
	}
	return strings.Join(parts, sep)
}

func (h host) isSep(c byte) bool { return c == '/' || (h.goos == "windows" && c == '\\') }

// base is the last element of a path and dir everything before it ("" when there is nothing before it).
func (h host) base(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if h.isSep(path[i]) {
			return path[i+1:]
		}
	}
	return path
}

func (h host) dir(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if h.isSep(path[i]) {
			if i == 0 {
				return path[:1]
			}
			return path[:i]
		}
	}
	return ""
}

// under reports whether path is inside dir (not dir itself) and returns the part below it.
func (h host) under(path, dir string) (rest string, ok bool) {
	if dir == "" {
		return "", false
	}
	for len(dir) > 1 && h.isSep(dir[len(dir)-1]) {
		dir = dir[:len(dir)-1]
	}
	if len(path) > len(dir)+1 && strings.HasPrefix(path, dir) && h.isSep(path[len(dir)]) {
		return path[len(dir)+1:], true
	}
	return "", false
}

// tilde writes a path under the home directory as "~/…" with forward slashes, so that a record never carries the
// home directory's own name. Other paths are returned as they are.
func (h host) tilde(path string) string {
	if h.home != "" && path == h.home {
		return "~"
	}
	if rest, ok := h.under(path, h.home); ok {
		if h.goos == "windows" {
			rest = strings.ReplaceAll(rest, `\`, "/")
		}
		return "~/" + rest
	}
	return path
}

// expandHome turns a configured "~/…" path into a path under the home directory.
func (h host) expandHome(path string) string {
	if rest, ok := strings.CutPrefix(path, "~"); ok && h.home != "" && (rest == "" || rest[0] == '/' || rest[0] == '\\') {
		return h.join(h.home, strings.TrimLeft(rest, `/\`))
	}
	if h.goos == "windows" {
		return strings.ReplaceAll(path, "/", `\`)
	}
	return path
}

// configDir is where applications keep per-user settings: ~/Library/Application Support, %APPDATA% or
// $XDG_CONFIG_HOME (~/.config).
func (h host) configDir() string {
	switch h.goos {
	case "darwin":
		return h.join(h.home, "Library/Application Support")
	case "windows":
		if v := h.sys.Env("APPDATA"); v != "" {
			return v
		}
		return h.join(h.home, `AppData\Roaming`)
	}
	if v := h.sys.Env("XDG_CONFIG_HOME"); v != "" {
		return v
	}
	return h.join(h.home, ".config")
}

// isFile and isDir follow links, as the tools that read these files do.
func (h host) isFile(path string) bool {
	fi, err := h.sys.Stat(path)
	return err == nil && fi.Regular
}

func (h host) isDir(path string) bool {
	fi, err := h.sys.Stat(path)
	return err == nil && fi.Dir
}

// maxConfig bounds a settings file: they are small, and anything larger is not what is expected.
const maxConfig = 4 << 20

// readText reads a small settings file as UTF-8 text.
func (h host) readText(path string) (string, error) {
	data, err := h.sys.ReadFile(path, maxConfig)
	if err != nil {
		return "", err
	}
	if !validUTF8(data) {
		return "", errNotText
	}
	return string(data), nil
}

// joinCapped joins at most max items and says how many were left out.
func joinCapped(items []string, max int) string {
	if len(items) <= max {
		return strings.Join(items, ",")
	}
	return strings.Join(items[:max], ",") + ",+" + strconv.Itoa(len(items)-max) + " more"
}
