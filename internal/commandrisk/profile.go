package commandrisk

import (
	"crypto/sha256"
	"embed"
	"fmt"
)

//go:embed commandrisk.go
var sources embed.FS

// Profile identifies this rule set so saved baselines notice when it changes.
func Profile() string {
	data, _ := sources.ReadFile("commandrisk.go")
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
