package diff

import (
	"reflect"
	"testing"
)

func g(ids ...string) []Group {
	var out []Group
	for _, id := range ids {
		out = append(out, Group{ID: id, Name: "n" + id})
	}
	return out
}

func TestCompareGroups(t *testing.T) {
	tests := []struct {
		name         string
		a, b         []Group
		onlyA, onlyB []Group
		common       int
	}{
		{"both nil", nil, nil, []Group{}, []Group{}, 0},
		{"only a side", g("b", "a"), nil, g("a", "b"), []Group{}, 0},
		{"only b side", nil, g("b"), []Group{}, g("b"), 0},
		{"identical", g("a", "b"), g("b", "a"), []Group{}, []Group{}, 2},
		{"both directions sorted", g("z", "m", "a"), g("m", "q", "c"), g("a", "z"), g("c", "q"), 1},
		{"duplicates collapsed", g("b", "a", "b", "x"), g("c", "c", "x", "x"), g("a", "b"), g("c"), 1},
		{"empty ids ignored", g("", "a"), g(""), g("a"), []Group{}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := CompareGroups(tt.a, tt.b)
			if !reflect.DeepEqual(got.OnlyA, tt.onlyA) || !reflect.DeepEqual(got.OnlyB, tt.onlyB) || got.CommonCount != tt.common {
				t.Fatalf("got %+v, want onlyA=%v onlyB=%v common=%d", got, tt.onlyA, tt.onlyB, tt.common)
			}
		})
	}
}

func TestCompareGroupsDoesNotMutateInputs(t *testing.T) {
	a, b := g("c", "a", "b"), g("b")
	CompareGroups(a, b)
	if !reflect.DeepEqual(a, g("c", "a", "b")) || !reflect.DeepEqual(b, g("b")) {
		t.Fatalf("inputs mutated: %v %v", a, b)
	}
}
