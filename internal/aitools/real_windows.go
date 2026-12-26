//go:build windows

package aitools

import (
	"io/fs"
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func openRegular(path string) (*os.File, error) { return os.Open(path) }

func ownerOf(fs.FileInfo) int { return -1 }

// currentIdentity: a run as LocalSystem is privileged. When the account cannot be read the run counts as
// privileged, so that nothing is started.
func currentIdentity() Identity {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	return Identity{UID: -1, Privileged: err != nil || u.User.Sid.IsWellKnown(windows.WinLocalSystemSid)}
}

// resolveProgram finds the program the way Windows programs are found (PATH and PATHEXT of the module, which the
// launch passes on). A program in the current directory is refused.
func resolveProgram(l Launch) (string, error) {
	if l.Program == "" {
		return "", errNoProgram
	}
	path, err := exec.LookPath(l.Program)
	if err != nil {
		return "", errNoProgram
	}
	return path, nil
}

const createNoWindow = 0x0800_0000

func prepare(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow | windows.CREATE_NEW_PROCESS_GROUP, HideWindow: true}
}

// processGroup is a job object: closing it ends the server and everything it started.
type processGroup struct{ job windows.Handle }

func groupOf(cmd *exec.Cmd) processGroup {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return processGroup{}
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE},
	}
	_, _ = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return processGroup{}
	}
	defer windows.CloseHandle(proc)
	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		_ = windows.CloseHandle(job)
		return processGroup{}
	}
	return processGroup{job: job}
}

func (g processGroup) kill(*exec.Cmd) {
	if g.job != 0 {
		_ = windows.TerminateJobObject(g.job, 1)
		_ = windows.CloseHandle(g.job)
	}
}

// maxCommandLineBytes bounds the command line read of one process (UTF-16, so 64 KiB is 32 Ki characters: the
// Windows limit).
const maxCommandLineBytes = 64 << 10

// ProcessCommandLines lists the command lines of the processes that run as the same account as the module:
// a snapshot of the processes, and for each one the module may open (PROCESS_QUERY_LIMITED_INFORMATION) whose
// token's user is ours, its command line (NtQueryInformationProcess, ProcessCommandLineInformation, Windows 8.1
// and later) split as Windows programs split it. Nothing else of a process is read.
func (*realSystem) ProcessCommandLines() ([][]string, error) {
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	var out [][]string
	for err = windows.Process32First(snap, &e); err == nil && len(out) < maxProcesses; err = windows.Process32Next(snap, &e) {
		if e.ProcessID == 0 || e.ProcessID == windows.GetCurrentProcessId() {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, e.ProcessID)
		if err != nil {
			continue // another account's, protected, or gone
		}
		if ownedBy(h, me.User.Sid) {
			if line, ok := commandLine(h); ok {
				if args, err := windows.DecomposeCommandLine(line); err == nil && len(args) > 0 {
					out = append(out, args)
				}
			}
		}
		_ = windows.CloseHandle(h)
	}
	return out, nil
}

// ownedBy reports whether the process runs as the account of sid.
func ownedBy(h windows.Handle, sid *windows.SID) bool {
	var tok windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok) != nil {
		return false
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	return err == nil && u.User.Sid.Equals(sid)
}

// commandLine reads the command line of a process: a UNICODE_STRING followed by its characters, in one buffer.
func commandLine(h windows.Handle) (string, bool) {
	size := uint32(4096)
	for range 3 {
		// []uint64 so the UNICODE_STRING at its start is pointer-aligned.
		buf := make([]uint64, (size+7)/8)
		var need uint32
		err := windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&buf[0]), uint32(len(buf)*8), &need)
		if err == nil {
			us := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0]))
			if us.Buffer == nil || us.Length == 0 || uint32(us.Length) > uint32(len(buf)*8) {
				return "", false
			}
			return us.String(), true
		}
		if need <= size || need > maxCommandLineBytes+uint32(unsafe.Sizeof(windows.NTUnicodeString{})) {
			return "", false
		}
		size = need
	}
	return "", false
}
