package simulation

// TechniqueCount is how many simulations test one ATT&CK technique and ended
// with one result. An empty result: not run yet.
type TechniqueCount struct {
	Tactic        string `json:"tactic"`
	TechniqueID   string `json:"technique_id"`
	TechniqueName string `json:"technique_name"`
	LastResult    string `json:"last_result"`
	Count         int    `json:"count"`
}
