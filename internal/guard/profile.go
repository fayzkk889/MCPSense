package guard

import (
	"embed"

	"github.com/fayzkk889/MCPSense/internal/detection"
)

// Keep the list of production files complete.
//
//go:embed profile.go address.go apps.go attack.go attack_words.go authority.go auto.go code.go command.go disguise.go effects.go engine.go follow.go hidden.go inspect.go intent.go languages.go launch.go laws.go ledger.go mine.go outflow.go paths.go places.go platform_js.go platform_native.go policy.go project.go proxy.go resolve.go review.go roles.go secrets.go shell.go slots.go store.go suspicion.go targets.go
var sources embed.FS

// Profile identifies the rules that the scanner shares with the guard.
func Profile() string { return detection.SourceDigest(sources) }
