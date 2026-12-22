//go:build !js

package guard

import (
	"context"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/mattn/go-isatty"
)

// Environ returns the guard's own environment.
func Environ() map[string]string {
	out := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			out[k] = v
		}
	}
	return out
}

// SessionKey identifies the client process that started this guard. Guards
// sharing it share taint.
func SessionKey() string { return "ppid-" + strconv.Itoa(os.Getppid()) }

// IsTerminal reports whether a person is at this process's terminal.
func IsTerminal() bool {
	return isatty.IsTerminal(os.Stdin.Fd()) || isatty.IsCygwinTerminal(os.Stdin.Fd())
}

// IsWindows reports the host OS.
func IsWindows() bool { return runtime.GOOS == "windows" }

// StartChild starts the guarded server with exactly env. Its stderr goes to
// the guard's stderr so client logs still show server messages.
func StartChild(ctx context.Context, argv, env []string) (io.WriteCloser, io.ReadCloser, func(), error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, nil, err
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = stdin.Close()
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
		})
	}
	return stdin, stdout, stop, nil
}
