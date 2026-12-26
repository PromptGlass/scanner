//go:build unix

package aitools

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// openRegular opens a file for reading without blocking on a pipe or a device.
func openRegular(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

func ownerOf(fi fs.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}

func currentIdentity() Identity {
	uid := os.Geteuid()
	return Identity{UID: uid, Privileged: uid == 0}
}

// resolveProgram finds the program of a launch: a path as it is written, a bare name in the directories of the
// launch's own PATH. A relative PATH entry is never searched.
func resolveProgram(l Launch) (string, error) {
	if l.Program == "" {
		return "", errNoProgram
	}
	if strings.Contains(l.Program, "/") {
		return l.Program, nil
	}
	for _, e := range l.Env {
		dirs, ok := strings.CutPrefix(e, "PATH=")
		if !ok {
			continue
		}
		for _, dir := range strings.Split(dirs, ":") {
			if !filepath.IsAbs(dir) {
				continue
			}
			candidate := filepath.Join(dir, l.Program)
			if fi, err := os.Stat(candidate); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
				return candidate, nil
			}
		}
	}
	return "", errNoProgram
}

// prepare puts the server in its own process group, so that everything it starts can be killed with it.
func prepare(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

type processGroup struct{}

func groupOf(*exec.Cmd) processGroup { return processGroup{} }

func (processGroup) kill(cmd *exec.Cmd) {
	if pid := cmd.Process.Pid; pid > 1 {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
}

// ProcessCommandLines is used on Windows only: Linux reads /proc and macOS and AIX run ps (programs.go).
func (*realSystem) ProcessCommandLines() ([][]string, error) { return nil, fs.ErrNotExist }
