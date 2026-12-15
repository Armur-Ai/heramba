package integrity

import "testing"

func TestCategoriesAllValid(t *testing.T) {
	cats := Categories()
	if len(cats) != 9 {
		t.Fatalf("expected 9 protected-state categories, got %d", len(cats))
	}
	seen := map[Category]bool{}
	for _, c := range cats {
		if !c.Valid() {
			t.Errorf("category %q reported invalid but is in the canonical set", c)
		}
		if seen[c] {
			t.Errorf("category %q listed twice", c)
		}
		seen[c] = true
		if c.String() != string(c) {
			t.Errorf("String() mismatch for %q", c)
		}
		if c.Description() == "" || c.Description() == "unknown" {
			t.Errorf("category %q has no description", c)
		}
	}
}

func TestCategoryValidRejectsUnknown(t *testing.T) {
	for _, bad := range []Category{"", "App_Config", "nonsense", "APP_CONFIG"} {
		if bad.Valid() {
			t.Errorf("unknown category %q should be invalid", bad)
		}
		if bad.Description() != "unknown" {
			t.Errorf("unknown category %q should describe as unknown, got %q", bad, bad.Description())
		}
	}
}

func TestCategoriesReturnsFreshSlice(t *testing.T) {
	a := Categories()
	a[0] = "mutated"
	b := Categories()
	if b[0] == "mutated" {
		t.Fatal("Categories() must return a fresh slice; mutation leaked")
	}
}
