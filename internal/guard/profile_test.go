package guard

import (
	"os"
	"strings"
	"testing"
)

func TestAllProductionSourcesHaveIdentity(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if n := e.Name(); strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") {
			if _, err := sources.ReadFile(n); err != nil {
				t.Errorf("production source omitted from identity: %s", n)
			}
		}
	}
}
