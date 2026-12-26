package aitools

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sync"
	"time"
)

// realSystem is the System of the machine the module runs on.
type realSystem struct {
	once   sync.Once
	client *http.Client
}

// NewSystem returns the System of this machine.
func NewSystem() System { return &realSystem{} }

func (*realSystem) ReadFile(path string, max int64) ([]byte, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errNotRegular
	}
	if fi.Size() > max {
		return nil, errTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, errTooLarge
	}
	return data, nil
}

func (*realSystem) ReadDir(path string) ([]DirEntry, error) {
	entries, err := os.ReadDir(path) // sorted by name; the type is the entry's own, a link is a link
	if err != nil {
		return nil, err
	}
	out := make([]DirEntry, len(entries))
	for i, e := range entries {
		out[i] = DirEntry{Name: e.Name(), Dir: e.Type().IsDir(), Regular: e.Type().IsRegular()}
	}
	return out, nil
}

func (*realSystem) Stat(path string) (FileInfo, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return FileInfo{}, err
	}
	return FileInfo{Size: fi.Size(), Regular: fi.Mode().IsRegular(), Dir: fi.IsDir(), Mode: fi.Mode().Perm(), UID: ownerOf(fi)}, nil
}

// WriteFile replaces a file in one step: a temporary file beside it, renamed over it. The state is the user's
// own and nobody else's to read.
func (*realSystem) WriteFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (*realSystem) Home() string {
	home, _ := os.UserHomeDir()
	return home
}

func (*realSystem) User() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	if v := os.Getenv("USER"); v != "" {
		return v
	}
	return os.Getenv("USERNAME")
}

func (*realSystem) Env(name string) string { return os.Getenv(name) }

func (*realSystem) Identity() Identity { return currentIdentity() }

func (*realSystem) Now() time.Time { return time.Now() }

// maxOutput bounds what is kept of one program's output.
const maxOutput = 16 << 20

type capped struct {
	buf []byte
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - len(c.buf); room > 0 {
		c.buf = append(c.buf, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

func (*realSystem) Run(ctx context.Context, name string, extra ...string) ([]byte, error) {
	p, ok := programByName(name)
	if !ok || len(extra) != p.Extra {
		return nil, errNotInTable
	}
	path := ""
	for _, candidate := range p.Paths {
		if fi, err := os.Stat(candidate); err == nil && fi.Mode().IsRegular() {
			path = candidate
			break
		}
	}
	if path == "" {
		return nil, fs.ErrNotExist
	}
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, append(append([]string{}, p.Args...), extra...)...)
	cmd.Env = programEnv
	out := &capped{max: maxOutput}
	cmd.Stdout = out
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return out.buf, nil
}

// HTTPClient is TLS 1.3 only, and never follows a redirect: the headers a configuration holds go to the server
// it names and nowhere else.
func (s *realSystem) HTTPClient() *http.Client {
	s.once.Do(func() { s.client = newHTTPClient(&tls.Config{MinVersion: tls.VersionTLS13}) })
	return s.client
}

func newHTTPClient(cfg *tls.Config) *http.Client {
	cfg.MinVersion = tls.VersionTLS13
	return &http.Client{
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			TLSClientConfig:     cfg,
			TLSHandshakeTimeout: 5 * time.Second,
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        8,
			IdleConnTimeout:     30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// realProcess is a started MCP server.
type realProcess struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	group  processGroup
	once   sync.Once
}

func (p *realProcess) Stdin() io.Writer  { return p.stdin }
func (p *realProcess) Stdout() io.Reader { return p.stdout }

func (p *realProcess) Kill() {
	p.once.Do(func() {
		p.group.kill(p.cmd)
		_ = p.cmd.Process.Kill()
		_ = p.stdin.Close()
		_ = p.cmd.Wait() // closes the output; bounded by WaitDelay
	})
}

func (*realSystem) Start(_ context.Context, l Launch) (Process, error) {
	path, err := resolveProgram(l)
	if err != nil {
		return nil, err
	}
	cmd := &exec.Cmd{Path: path, Args: append([]string{l.Program}, l.Args...), Env: l.Env, Dir: l.Dir}
	if cmd.Env == nil {
		cmd.Env = []string{} // never the module's own environment
	}
	cmd.WaitDelay = 2 * time.Second
	prepare(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &realProcess{cmd: cmd, stdin: stdin, stdout: stdout, group: groupOf(cmd)}, nil
}

var errNoProgram = errors.New("program not found")
