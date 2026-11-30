package attack

import (
	"slices"
	"testing"
)

func TestLookup(t *testing.T) {
	tech, ok := Lookup("T1110.003")
	if !ok || tech.Tactic != CredentialAccess {
		t.Fatalf("lookup: %+v %v", tech, ok)
	}
	if _, ok := Lookup("T9999"); ok {
		t.Fatal("unknown id must not resolve")
	}
}

func TestURL(t *testing.T) {
	if got := MustLookup("T1548.003").URL(); got != "https://attack.mitre.org/techniques/T1548/003/" {
		t.Fatalf("url = %s", got)
	}
}

func TestEveryTechniqueHasKnownTactic(t *testing.T) {
	for _, tech := range All() {
		if !slices.Contains(Tactics, tech.Tactic) {
			t.Errorf("%s: tactic %q not in Tactics", tech.ID, tech.Tactic)
		}
	}
}

func TestAllIsACopy(t *testing.T) {
	a := All()
	a[0].Name = "changed"
	if MustLookup(a[0].ID).Name == "changed" {
		t.Fatal("All must not expose the catalog")
	}
}
