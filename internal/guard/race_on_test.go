//go:build race

package guard

// The race detector slows code ten times and more, so time limits do not apply.
const underRace = true
