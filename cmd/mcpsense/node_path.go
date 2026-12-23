package main

import (
	"os"
	"regexp"

	"github.com/fayzkk889/MCPSense/internal/nodebridge"
)

var (
	brewNode = regexp.MustCompile("^(.*)/Cellar/(node(?:@[0-9]+)?)/[^/]+/bin/node$")
	snapNode = regexp.MustCompile("^/snap/([^/]+)/[0-9]+/(.*)$")
)

// lastingNode returns a path to the same Node.js that still works after an
// update. Homebrew and Snap run Node from a folder named after its version and
// delete that folder later, which would stop every protected server.
func lastingNode(node string) string {
	path := brewNode.ReplaceAllString(node, "$1/opt/$2/bin/node")
	path = snapNode.ReplaceAllString(path, "/snap/$1/current/$2")
	if path == node {
		return node
	}
	if _, err := os.Stat(path); err != nil {
		return node
	}
	if real, err := nodebridge.RealPath(path); err != nil || real != node {
		return node
	}
	return path
}
