//go:build js && wasm

package guard

import (
	"context"
	"io"
	"syscall/js"

	"github.com/fayzkk889/MCPSense/internal/nodebridge"
)

// Environ returns the Node process environment. The wasm runtime itself only
// receives HOME, TMPDIR and TZ, so read the real environment from Node.
func Environ() map[string]string {
	out := map[string]string{}
	env := js.Global().Get("process").Get("env")
	if env.Type() != js.TypeObject {
		return out
	}
	keys := js.Global().Get("Object").Call("keys", env)
	for i := 0; i < keys.Length(); i++ {
		k := keys.Index(i).String()
		if v := env.Get(k); v.Type() == js.TypeString {
			out[k] = v.String()
		}
	}
	return out
}

// SessionKey identifies the client process that started this guard.
func SessionKey() string {
	ppid := js.Global().Get("process").Get("ppid")
	if ppid.Type() != js.TypeNumber {
		return "ppid-unknown"
	}
	return "ppid-" + js.Global().Get("String").Invoke(ppid).String()
}

// IsTerminal reports whether a person is at this process's terminal.
func IsTerminal() bool {
	tty := js.Global().Get("process").Get("stdin").Get("isTTY")
	return tty.Type() == js.TypeBoolean && tty.Bool()
}

// IsWindows reports the host OS.
func IsWindows() bool { return nodebridge.Windows() }

// StartChild starts the guarded server with exactly env through the Node host.
func StartChild(ctx context.Context, argv, env []string) (io.WriteCloser, io.ReadCloser, func(), error) {
	return nodebridge.StartProcessEnv(ctx, argv, env)
}
