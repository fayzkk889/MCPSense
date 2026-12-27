package report

import (
	"bytes"
	"testing"

	"github.com/fayzkk889/MCPSense/internal/models"
)

// Older Windows consoles turn anything else into garbage.
func TestTerminalReportIsPlainText(t *testing.T) {
	var out bytes.Buffer
	if err := (&CLIReporter{NoColor: true}).Write(&models.Report{Target: "server.json", Score: 90, Findings: []models.Finding{{ID: "A-1", Severity: models.SeverityHigh, Title: "t", Description: "d", Remediation: "r"}}}, &out); err != nil {
		t.Fatal(err)
	}
	for _, r := range out.String() {
		if r > 126 {
			t.Fatalf("%q in the report:\n%s", r, out.String())
		}
	}
}
