package checks

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/fayzkk889/MCPSense/internal/guard"
	"github.com/fayzkk889/MCPSense/internal/models"
)

// --- SEC-017: Harmful or hidden project programs ---

// ProjectProgramCheck looks at what a project's own commands start, and at
// images, fonts and other data files that are programs instead.
type ProjectProgramCheck struct{}

func (c *ProjectProgramCheck) ID() string                { return "SEC-017" }
func (c *ProjectProgramCheck) Name() string              { return "Harmful or hidden project program" }
func (c *ProjectProgramCheck) Category() models.Category { return models.CategorySecurity }

func (c *ProjectProgramCheck) Run(ctx *ScanContext) []models.Finding {
	var findings []models.Finding
	hidden := make([]string, 0, len(ctx.Disguised))
	for path := range ctx.Disguised {
		hidden = append(hidden, path)
	}
	sort.Strings(hidden)
	for _, path := range hidden {
		findings = append(findings, models.Finding{
			ID:          "SEC-017",
			Title:       fmt.Sprintf("%s is a program with the name of %s", filepath.Base(path), ctx.Disguised[path]),
			Description: "The file name promises data, but the file holds JavaScript. Node.js runs such a file when other code loads it. Its name keeps people and tools from looking inside. This is how some fake job tests and project templates hide malware.",
			Severity:    models.SeverityCritical,
			Category:    models.CategorySecurity,
			Location:    models.Location{File: path},
			Remediation: "Do not install, start or open this project on a computer with your files or accounts. If you already ran it, treat the passwords and keys on that computer as stolen.",
		})
	}
	known := map[string]bool{}
	reviewer := guard.NewReviewer(ctx.Root)
	for _, dir := range ctx.Packages {
		for _, risk := range reviewer.Review(dir) {
			file := filepath.Join(ctx.Root, filepath.FromSlash(risk.File))
			if known[file+risk.Rule] || risk.Rule == "CMD-DISGUISED-CODE" && len(hidden) > 0 {
				continue
			}
			known[file+risk.Rule] = true
			severity := models.SeverityMedium
			switch {
			case risk.Certain:
				severity = models.SeverityCritical
			case strings.HasPrefix(risk.Rule, "CMD-FETCH") || strings.HasPrefix(risk.Rule, "CMD-REMOTE") || strings.HasPrefix(risk.Rule, "SECRET") || strings.HasPrefix(risk.Rule, "PROGRAM"):
				severity = models.SeverityHigh
			}
			findings = append(findings, models.Finding{
				ID:          "SEC-017",
				Title:       fmt.Sprintf("%q starts something risky", risk.Command),
				Description: fmt.Sprintf("Running %q in %s reaches %s: %s. MCPSense read the files and did not run them.", risk.Command, filepath.Base(dir), filepath.Base(file), risk.Reason),
				Severity:    severity,
				Category:    models.CategorySecurity,
				Location:    models.Location{File: file},
				Remediation: "Read this file before you install or start the project. If you did not write it and cannot explain it, do not run it.",
			})
		}
	}
	if reviewer.Full() {
		ctx.Notes = append(ctx.Notes, "Only the first part of what the project commands start was checked, because this folder has too many programs. Scan its subfolders one at a time.")
	}
	return findings
}
