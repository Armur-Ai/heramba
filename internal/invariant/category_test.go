package invariant

import "testing"

func TestCategoriesAllValidWithDescriptions(t *testing.T) {
	cats := Categories()
	if len(cats) != 7 {
		t.Fatalf("want 7 categories, got %d", len(cats))
	}
	seen := map[Category]bool{}
	for _, c := range cats {
		if !c.Valid() {
			t.Errorf("category %q reported invalid", c)
		}
		if c.String() != string(c) {
			t.Errorf("String() = %q, want %q", c.String(), c)
		}
		if d := c.Description(); d == "" || d == "unknown" {
			t.Errorf("category %q has no description: %q", c, d)
		}
		if seen[c] {
			t.Errorf("duplicate category %q", c)
		}
		seen[c] = true
	}
}

func TestCategoryUnknownRejected(t *testing.T) {
	var c Category = "made_up"
	if c.Valid() {
		t.Fatal("unknown category reported valid")
	}
	if c.Description() != "unknown" {
		t.Fatalf("unknown description = %q", c.Description())
	}
}

func TestCategoriesFreshSlice(t *testing.T) {
	a := Categories()
	a[0] = "mutated"
	if Categories()[0] == "mutated" {
		t.Fatal("Categories() shares backing array between calls")
	}
}
