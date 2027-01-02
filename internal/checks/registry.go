package checks

import (
	"context"
	"github.com/fayzkk889/MCPSense/internal/detection"
	"github.com/fayzkk889/MCPSense/internal/models"
)

// ScanContext holds all input data available to checks during a scan.
type ScanContext struct {
	Context        context.Context
	Dependencies   *models.DependencyInventory
	InputPaths     []string
	Root           string // what the user asked to scan
	ManifestFile   string
	ComponentFiles map[string]string
	Errors         []error
	AdvisoryState  string
	AdvisoryScope  string
	Notes          []string // what was not checked, in plain words
	Discovered     bool     // the lockfiles were found in a folder, not chosen
	Manifest       *models.MCPManifest
	ClientConfig   *models.MCPClientConfig
	SourceFiles    map[string]string
	Packages       []string          // folders with a package.json that has commands
	Disguised      map[string]string // programs named like data, and what they pretend to be
	SkillFiles     map[string]string // path -> content, for skill scanning
	AgentSettings  map[string]string // path -> content: agent settings and repository .env files; never echo values
	Patterns       *detection.PatternEngine
	screened       map[string][]sourceHit // source files already looked at
	linked         *sourceLinks           // the source files, read together
}

// Check defines the interface all checks must implement.
type Check interface {
	ID() string
	Name() string
	Category() models.Category
	Run(ctx *ScanContext) []models.Finding
}

// Registry holds all registered checks and runs them.
type Registry struct {
	checks []Check
}

// NewRegistry creates a Registry pre-loaded with all built-in checks.
func NewRegistry() *Registry {
	r := &Registry{}

	// Spec compliance checks
	r.Register(&SpecManifestStructureCheck{})
	r.Register(&SpecToolSchemaCheck{})
	r.Register(&SpecToolNamingCheck{})
	r.Register(&SpecResourceURICheck{})
	r.Register(&SpecProtocolVersionCheck{})

	// Security checks
	r.Register(&InjectionCheck{})
	r.Register(&ShellExecCheck{})
	r.Register(&SSRFCheck{})
	r.Register(&PathTraversalCheck{})
	r.Register(&MissingAuthCheck{})
	r.Register(&ResourceScopeCheck{})
	r.Register(&CommandInjectionCheck{})
	r.Register(&DataExfilCheck{})

	// Tool poisoning checks
	r.Register(&InvisibleUnicodeCheck{})
	r.Register(&HomoglyphCheck{})
	r.Register(&ExfilInstructionCheck{})
	r.Register(&CrossToolManipulationCheck{})
	r.Register(&AnnotationIntegrityCheck{})

	// Client config checks
	r.Register(&ConfigCommandInjectionCheck{})
	r.Register(&ConfigEnvLeakageCheck{})
	r.Register(&ConfigUnverifiedSourceCheck{})

	// Project checks
	r.Register(&ProjectProgramCheck{})

	// Skill scanning checks
	r.Register(&SkillInjectionCheck{})
	r.Register(&SkillToolGrantCheck{})
	r.Register(&SkillSensitiveRefCheck{})
	r.Register(&SkillDangerousActionCheck{})

	// Agent settings checks
	r.Register(&AgentAutoApproveCheck{})
	r.Register(&AgentHomeRedirectCheck{})
	r.Register(&AgentHookCheck{})

	// CVE cross-reference check
	r.Register(&DependencyCVECheck{})

	// Tool quality checks
	r.Register(&DescriptionClarityCheck{})
	r.Register(&AmbiguousParamCheck{})
	r.Register(&MissingParamDescCheck{})
	r.Register(&DuplicateToolCheck{})
	r.Register(&MissingExamplesCheck{})
	r.Register(&ExcessiveToolCountCheck{})
	r.Register(&InputConstraintCheck{})

	return r
}

// Register adds a check to the registry.
func (r *Registry) Register(c Check) {
	r.checks = append(r.checks, c)
}

// RunAll executes all checks and returns combined findings.
func (r *Registry) RunAll(ctx *ScanContext) []models.Finding {
	var findings []models.Finding
	for _, c := range r.checks {
		findings = append(findings, c.Run(ctx)...)
	}
	return findings
}

// RunByIDs executes only the checks with the given IDs.
func (r *Registry) RunByIDs(ctx *ScanContext, ids []string) []models.Finding {
	idSet := make(map[string]bool, len(ids))
	for _, id := range ids {
		idSet[id] = true
	}
	var findings []models.Finding
	for _, c := range r.checks {
		if idSet[c.ID()] {
			findings = append(findings, c.Run(ctx)...)
		}
	}
	return findings
}

// RunExcluding executes all checks except those with the given IDs.
func (r *Registry) RunExcluding(ctx *ScanContext, excludeIDs []string) []models.Finding {
	excludeSet := make(map[string]bool, len(excludeIDs))
	for _, id := range excludeIDs {
		excludeSet[id] = true
	}
	var findings []models.Finding
	for _, c := range r.checks {
		if !excludeSet[c.ID()] {
			findings = append(findings, c.Run(ctx)...)
		}
	}
	return findings
}

// AllChecks returns the list of registered checks.
func (r *Registry) AllChecks() []Check {
	return r.checks
}
