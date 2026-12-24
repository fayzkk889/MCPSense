package models

// Coverage describes only the explicitly evaluated scope, never overall security.
type Coverage struct {
	DetectorProfile string   `json:"detector_profile"`
	MetadataFields  []string `json:"metadata_fields,omitempty"`
	Unassessed      []string `json:"unassessed,omitempty"`
	Inputs          []string `json:"inputs"`
	Protocol        string   `json:"protocol,omitempty"`
	Baseline        string   `json:"baseline"`
	BaselineHash    string   `json:"baseline_hash,omitempty"`
	BaselineFields  []string `json:"baseline_fields,omitempty"`
	BaselineWarning string   `json:"baseline_warning,omitempty"`
	State           string   `json:"state"`
	Surfaces        []string `json:"surfaces"`
	SelectedChecks  []string `json:"selected_checks"`
	SkippedChecks   []string `json:"skipped_checks"`
	Advisories      string   `json:"advisories"`
	AdvisoryScope   string   `json:"advisory_scope,omitempty"`
	DependencyScope []string `json:"dependency_scope,omitempty"`
	// Notes say in plain words what a person might expect to be checked and was not.
	Notes []string `json:"notes,omitempty"`
}
