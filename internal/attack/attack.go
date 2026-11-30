// Package attack holds the slice of the MITRE ATT&CK enterprise matrix
// that authentication logs can give evidence for.
package attack

import "strings"

// Tactic names, in kill-chain order.
const (
	InitialAccess       = "Initial Access"
	CredentialAccess    = "Credential Access" //nolint:gosec // tactic name, not a credential
	Discovery           = "Discovery"
	PrivilegeEscalation = "Privilege Escalation"
	LateralMovement     = "Lateral Movement"
)

// Tactics lists every tactic the catalog uses, in matrix order.
var Tactics = []string{InitialAccess, CredentialAccess, Discovery, PrivilegeEscalation, LateralMovement}

// Technique is one ATT&CK technique or sub-technique.
type Technique struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Tactic string `json:"tactic"`
}

// URL links to the technique page on attack.mitre.org.
func (t Technique) URL() string {
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(t.ID, ".", "/") + "/"
}

var catalog = []Technique{
	{"T1078", "Valid Accounts", InitialAccess},
	{"T1078.003", "Valid Accounts: Local Accounts", InitialAccess},
	{"T1110", "Brute Force", CredentialAccess},
	{"T1110.001", "Brute Force: Password Guessing", CredentialAccess},
	{"T1110.003", "Brute Force: Password Spraying", CredentialAccess},
	{"T1110.004", "Brute Force: Credential Stuffing", CredentialAccess},
	{"T1087.001", "Account Discovery: Local Account", Discovery},
	{"T1548.003", "Abuse Elevation Control: Sudo and Sudo Caching", PrivilegeEscalation},
	{"T1021.004", "Remote Services: SSH", LateralMovement},
}

// All returns the catalog in matrix order.
func All() []Technique {
	out := make([]Technique, len(catalog))
	copy(out, catalog)
	return out
}

// Lookup returns the technique with the given ID.
func Lookup(id string) (Technique, bool) {
	for _, t := range catalog {
		if t.ID == id {
			return t, true
		}
	}
	return Technique{}, false
}

// MustLookup is Lookup for IDs known at compile time.
func MustLookup(id string) Technique {
	t, ok := Lookup(id)
	if !ok {
		panic("attack: unknown technique " + id)
	}
	return t
}
