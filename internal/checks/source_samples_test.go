package checks

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Short servers written to find misses and false alarms. Add every new one
// that is found here.
func TestSourceSamples(t *testing.T) {
	data, err := os.ReadFile("../../testdata/source-screening/samples.json")
	if err != nil {
		t.Fatal(err)
	}
	var samples struct {
		Dangerous, Ordinary []struct{ File, Kind, Code string }
	}
	if err := json.Unmarshal(data, &samples); err != nil {
		t.Fatal(err)
	}
	if len(samples.Dangerous) < 80 || len(samples.Ordinary) < 70 {
		t.Fatal("samples are missing")
	}
	want := map[string]string{"shell": "27", "code": "2", "net": "3", "path": "48", "sql": "8", "secret": "8", "steal": "8"}
	for _, s := range samples.Dangerous {
		if got := sourceIDs(s.File, strings.ReplaceAll(s.Code, "<cut>", "")); !strings.ContainsAny(got, want[s.Kind]) {
			t.Errorf("missed (%s), found %q:\n%s", s.Kind, got, s.Code)
		}
	}
	for _, s := range samples.Ordinary {
		if got := sourceIDs(s.File, strings.ReplaceAll(s.Code, "<cut>", "")); got != "" {
			t.Errorf("false alarm %q:\n%s", got, s.Code)
		}
	}
}
