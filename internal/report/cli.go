package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/fatih/color"
	"github.com/fayzkk889/MCPSense/internal/models"
)

// CLIReporter writes a human-readable colored terminal report.
type CLIReporter struct {
	NoColor  bool
	ShowDiff bool
}

var (
	colorCritical = color.New(color.FgRed, color.Bold)
	colorHigh     = color.New(color.FgRed)
	colorMedium   = color.New(color.FgYellow)
	colorLow      = color.New(color.FgBlue)
	colorInfo     = color.New(color.FgHiBlack)
	colorBold     = color.New(color.Bold)
	colorGreen    = color.New(color.FgGreen)
	colorCyan     = color.New(color.FgCyan)
)

// AppVersion is set by main.go at startup
var AppVersion = "dev"

// Write renders the report to the given writer.
func (r *CLIReporter) Write(report *models.Report, w io.Writer) error {
	report = report.ProtectedCopy(nil)
	if r.NoColor {
		color.NoColor = true
	}

	r.writeHeader(w, report)
	r.writeFindings(w, report)
	r.writeSummary(w, report)

	return nil
}

func (r *CLIReporter) writeHeader(w io.Writer, report *models.Report) {
	line := strings.Repeat("=", 54)
	fmt.Fprint(w, "\n")
	fmt.Fprint(w, colorBold.Sprint("+"+line+"+\n"))
	header := fmt.Sprintf("mcpsense v%s - MCP Server Security Scanner", AppVersion)
	fmt.Fprint(w, colorBold.Sprint(fmt.Sprintf("|  %-52s|\n", truncate(header, 52))))
	fmt.Fprint(w, colorBold.Sprint("+"+line+"+\n"))
	fmt.Fprint(w, colorBold.Sprint("|  "))
	fmt.Fprintf(w, "Target:  %-43s", truncate(report.Target, 43))
	fmt.Fprint(w, colorBold.Sprint("|\n"))
	fmt.Fprint(w, colorBold.Sprint("|  "))
	fmt.Fprintf(w, "Mode:    %-43s", truncate(report.ScanMode, 43))
	fmt.Fprint(w, colorBold.Sprint("|\n"))
	fmt.Fprint(w, colorBold.Sprint("|  "))
	scoreStr := fmt.Sprintf("%d/100 (finding score)", report.Score)
	scoreColored := scoreColor(report.Score).Sprint(scoreStr)
	padding := 43 - len(scoreStr)
	fmt.Fprintf(w, "Score:   %s%s", scoreColored, strings.Repeat(" ", padding))
	fmt.Fprint(w, colorBold.Sprint("|\n"))
	fmt.Fprint(w, colorBold.Sprint("+"+line+"+\n"))
	fmt.Fprintf(w, "  Version: %s\n", AppVersion)
	fmt.Fprintln(w, "  Score summarizes detected findings; it is not a probability of safety.")
	fmt.Fprintln(w, "  Metadata screening cannot prove that an integration is safe.")
	fmt.Fprintf(w, "  Security: %s; host authorization is not enforced by this scan.\n", report.Assessment.State)
	if len(report.Coverage.MetadataFields) > 0 {
		fmt.Fprintln(w, "  Inspected text: server instructions, tools and schema text, resources and prompt metadata.")
	}
	if len(report.Coverage.Unassessed) > 0 {
		fmt.Fprintln(w, "  Not assessed: runtime behavior, tool results, fetched content and unknown extensions.")
	}
	if report.Coverage.BaselineWarning != "" {
		fmt.Fprintln(w, "  Baseline coverage: "+report.Coverage.BaselineWarning)
	}
	if report.Dependencies != nil {
		if report.Coverage.Advisories == "completed" {
			fmt.Fprintln(w, "  Packages: looked up in the public vulnerability database OSV.dev; --offline turns that off.")
		}
		unresolved := 0
		for _, dep := range report.Dependencies.Packages {
			if dep.Unresolved != "" {
				unresolved++
			}
		}
		fmt.Fprintf(w, "  Dependency inventory: %d declared entries; %d unresolved; advisories %s.\n", len(report.Dependencies.Packages), unresolved, report.Coverage.Advisories)
		fmt.Fprintln(w, "  Scope: npm lockfiles only; installed code and effective security settings are not verified.")
		if unresolved > 0 {
			fmt.Fprintln(w, "  Unresolved entries have not been checked for advisories; inspect JSON dependencies.packages.")
		}
	} else if report.Coverage.AdvisoryScope != "" {
		fmt.Fprintln(w, "  Advisory scope: recognized launch packages only; project and transitive dependencies are not inventoried.")
	}
	fmt.Fprint(w, "\n")
}

func (r *CLIReporter) writeFindings(w io.Writer, report *models.Report) {
	if len(report.Findings) == 0 {
		colorGreen.Fprintln(w, "  No findings in the evaluated scope. This does not prove absence of vulnerabilities.")
		fmt.Fprintln(w)
		return
	}

	// Sort findings by severity weight (highest first).
	sorted := sortedFindings(report.Findings)

	for _, f := range sorted {
		r.writeFinding(w, f)
	}
}

func (r *CLIReporter) writeFinding(w io.Writer, f models.Finding) {
	sevColor := severityColor(f.Severity)
	sevLabel := strings.ToUpper(string(f.Severity))

	// Pad severity label to 10 chars.
	paddedSev := fmt.Sprintf("%-10s", sevLabel)

	owaspTag := ""
	if f.OWASP != "" {
		owaspTag = fmt.Sprintf(" [%s] ", f.OWASP)
	}

	fmt.Fprintf(w, "  %s %s %s %s\n",
		sevColor.Sprint(paddedSev),
		colorBold.Sprint(f.ID),
		colorInfo.Sprint(owaspTag),
		f.Title,
	)

	if f.Location.File != "" {
		loc := f.Location.File
		if f.Location.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Location.Line)
		}
		fmt.Fprintf(w, "           %s\n", colorCyan.Sprint("File: "+loc))
	}
	if f.Location.ToolName != "" {
		label := "Tool: "
		if f.ID == "CVE-001" {
			label = "Dependency location: "
		}
		fmt.Fprintf(w, "           %s\n", colorCyan.Sprint(label+f.Location.ToolName))
	}

	fmt.Fprintf(w, "           %s %s\n", colorHiBlack("->"), f.Description)
	fmt.Fprintf(w, "           %s %s\n", colorBold.Sprint("Fix:"), f.Remediation)

	if r.ShowDiff && (f.DiffOld != "" || f.DiffNew != "") {
		fmt.Fprintf(w, "           Before: %s\n", truncate(f.DiffOld, 300))
		fmt.Fprintf(w, "           After:  %s\n", truncate(f.DiffNew, 300))
	}

	fmt.Fprintln(w)
}

func (r *CLIReporter) writeSummary(w io.Writer, report *models.Report) {
	divider := strings.Repeat("-", 56)
	fmt.Fprintf(w, "  %s\n", divider)

	parts := []string{}
	for _, sev := range models.AllSeverities() {
		count := report.Summary.BySeverity[sev]
		if count == 0 {
			count = 0
		}
		label := fmt.Sprintf("%d %s", count, capitalizeFirst(string(sev)))
		parts = append(parts, severityColor(sev).Sprint(label))
	}
	fmt.Fprintf(w, "  Summary: %s\n", strings.Join(parts, " | "))

	if len(report.Summary.ByOWASP) > 0 {
		owaspParts := []string{}
		type entry struct {
			id    string
			count int
		}
		entries := make([]entry, 0, len(report.Summary.ByOWASP))
		for id, count := range report.Summary.ByOWASP {
			entries = append(entries, entry{id, count})
		}
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].count > entries[j].count
		})
		for _, e := range entries {
			owaspParts = append(owaspParts, fmt.Sprintf("%s (%d)", e.id, e.count))
		}
		fmt.Fprintf(w, "  OWASP MCP Top 10: %s\n", strings.Join(owaspParts, " \u00b7 "))
	}

	fmt.Fprintf(w, "  %s\n", divider)

	for i, note := range report.Coverage.Notes {
		if i == 0 {
			fmt.Fprintln(w, "\n  "+colorMedium.Sprint("What this scan left out"))
		}
		fmt.Fprintf(w, "  - %s\n", note)
	}
	fmt.Fprintln(w)
	star := "\u2b50"
	if r.NoColor {
		star = "*"
	}
	fmt.Fprintf(w, "  %s Star MCPSense if it helped: https://github.com/fayzkk889/MCPSense\n", star)
	fmt.Fprintln(w)
}

// sortedFindings returns findings sorted by severity weight descending.
func sortedFindings(findings []models.Finding) []models.Finding {
	sorted := make([]models.Finding, len(findings))
	copy(sorted, findings)

	// Simple insertion sort by severity score.
	for i := 1; i < len(sorted); i++ {
		for j := i; j > 0 && sorted[j].Severity.Score() > sorted[j-1].Severity.Score(); j-- {
			sorted[j], sorted[j-1] = sorted[j-1], sorted[j]
		}
	}
	return sorted
}

func severityColor(s models.Severity) *color.Color {
	switch s {
	case models.SeverityCritical:
		return colorCritical
	case models.SeverityHigh:
		return colorHigh
	case models.SeverityMedium:
		return colorMedium
	case models.SeverityLow:
		return colorLow
	default:
		return colorInfo
	}
}

func scoreColor(score int) *color.Color {
	switch {
	case score >= 80:
		return colorGreen
	case score >= 60:
		return colorMedium
	default:
		return colorCritical
	}
}

func colorHiBlack(s string) string {
	return colorInfo.Sprint(s)
}

// capitalizeFirst returns s with the first character uppercased.
func capitalizeFirst(s string) string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func truncate(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max-3]) + "..."
}
