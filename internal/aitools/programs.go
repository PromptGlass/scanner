package aitools

import (
	"context"
	"strconv"
	"strings"
	"time"
)

// program is one external program this package may run, with the exact arguments it is run with.
type program struct {
	Name string
	// Paths are the only places the program is looked for, in order: never PATH, never a path found on the
	// machine.
	Paths []string
	Args  []string
	// Extra is how many further arguments the caller gives (the user id whose processes are listed).
	Extra   int
	Timeout time.Duration
}

// programEnv is the whole environment of every program of the table: the C locale, so the output is what the
// parsers expect.
var programEnv = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}

// programs is every external program this package runs by itself. README.md repeats it for the manifest.
//
// Besides this table there is one thing that is started: a local MCP server the user has configured, for the tool
// probe, under the rules of stdio.go and the mcp_tool_probe kill switch. That is a command found on the machine,
// which no other module runs; README.md, "What the probe starts", says why this module does.
//
// Linux reads /proc and Windows asks the operating system for the command lines (real_windows.go): neither runs a
// program.
var programs = []program{
	// The user's own processes, with their command line: to find an agent started with approvals switched off.
	{Name: "ps-darwin", Paths: []string{"/bin/ps"}, Args: []string{"-x", "-o", "pid=,command=", "-U"}, Extra: 1, Timeout: 20 * time.Second},
	{Name: "ps-aix", Paths: []string{"/usr/bin/ps"}, Args: []string{"-o", "pid=,args=", "-U"}, Extra: 1, Timeout: 20 * time.Second},
}

func programByName(name string) (program, bool) {
	for _, p := range programs {
		if p.Name == name {
			return p, true
		}
	}
	return program{}, false
}

// maxProcesses bounds how many processes are looked at.
const maxProcesses = 20_000

// parsePS parses "pid command line" lines into processes: the name is the first word's last path element, the
// arguments the next words. Only the first maxArgv words after the name are kept.
func parsePS(out []byte) []process {
	var procs []process
	for _, line := range strings.Split(string(out), "\n") {
		if len(procs) >= maxProcesses {
			break
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if _, err := strconv.Atoi(fields[0]); err != nil {
			continue
		}
		procs = append(procs, processOf(fields[1:]))
	}
	return procs
}

// parseCmdline parses a Linux /proc/<pid>/cmdline: arguments ended by NUL.
func parseCmdline(data []byte) (process, bool) {
	args := strings.Split(strings.TrimRight(string(data), "\x00"), "\x00")
	if len(args) == 0 || args[0] == "" {
		return process{}, false
	}
	return processOf(args), true
}

func processOf(args []string) process {
	name := args[0]
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	argv := args
	if len(argv) > maxArgv {
		argv = argv[:maxArgv]
	}
	out := process{Name: clip(name)}
	for _, a := range argv {
		out.Argv = append(out.Argv, clip(a))
	}
	return out
}

// maxCmdline is how much of a process's command line is read.
const maxCmdline = 1 << 20

// processes lists the user's own running processes. ok is false where they cannot be listed.
func (h host) processes(ctx context.Context) (procs []process, ok bool) {
	who := h.sys.Identity()
	switch h.goos {
	case "linux":
		entries, err := h.sys.ReadDir("/proc")
		if err != nil {
			return nil, false
		}
		for _, e := range entries {
			if len(procs) >= maxProcesses {
				break
			}
			if _, err := strconv.Atoi(e.Name); err != nil || !e.Dir {
				continue
			}
			// Only the user's own processes: the owner of /proc/<pid> is the owner of the process.
			if fi, err := h.sys.Stat("/proc/" + e.Name); err != nil || fi.UID != who.UID {
				continue
			}
			data, err := h.sys.ReadFile("/proc/"+e.Name+"/cmdline", maxCmdline)
			if err != nil {
				continue
			}
			if p, ok := parseCmdline(data); ok {
				procs = append(procs, p)
			}
		}
		return procs, true
	case "darwin", "aix":
		if who.UID < 0 {
			return nil, false
		}
		out, err := h.sys.Run(ctx, "ps-"+h.goos, strconv.Itoa(who.UID))
		if err != nil {
			return nil, false
		}
		return parsePS(out), true
	case "windows":
		lines, err := h.sys.ProcessCommandLines()
		if err != nil {
			return nil, false
		}
		for _, args := range lines {
			if len(procs) >= maxProcesses {
				break
			}
			if len(args) > 0 && args[0] != "" {
				procs = append(procs, processOf(args))
			}
		}
		return procs, true
	}
	return nil, false
}
