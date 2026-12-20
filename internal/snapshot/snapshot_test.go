package snapshot

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestMarshal(t *testing.T) {
	tests := []struct {
		name    string
		group   string
		members []string
		want    string
	}{
		{"sorted and deduplicated", "g1", []string{"u3", "u1", "u2", "u1"},
			"{\n  \"schema_version\": \"1\",\n  \"group_id\": \"g1\",\n  \"member_ids\": [\n    \"u1\",\n    \"u2\",\n    \"u3\"\n  ]\n}\n"},
		{"empty slice", "g1", []string{},
			"{\n  \"schema_version\": \"1\",\n  \"group_id\": \"g1\",\n  \"member_ids\": []\n}\n"},
		{"nil slice", "g1", nil,
			"{\n  \"schema_version\": \"1\",\n  \"group_id\": \"g1\",\n  \"member_ids\": []\n}\n"},
		{"no html escaping", "g<1>", []string{"a&b"},
			"{\n  \"schema_version\": \"1\",\n  \"group_id\": \"g<1>\",\n  \"member_ids\": [\n    \"a&b\"\n  ]\n}\n"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Marshal(tc.group, tc.members)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Fatalf("got %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestMarshalReorderedIdentical(t *testing.T) {
	a, err := Marshal("g", []string{"c", "a", "b", "a"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Marshal("g", []string{"b", "a", "c"})
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatalf("not byte-identical:\n%s\n%s", a, b)
	}
}

func TestMarshalErrors(t *testing.T) {
	const secret = "SECRET"
	tests := []struct {
		name    string
		group   string
		members []string
		want    error
	}{
		{"empty group", "", []string{"u1"}, ErrInvalidGroupID},
		{"blank group", "  \t", nil, ErrInvalidGroupID},
		{"leading space group", " " + secret, nil, ErrInvalidGroupID},
		{"trailing newline group", secret + "\n", nil, ErrInvalidGroupID},
		{"invalid utf8 group", secret + "\xff", nil, ErrInvalidGroupID},
		{"empty member", "g", []string{"u1", ""}, ErrInvalidMemberID},
		{"blank member", "g", []string{" "}, ErrInvalidMemberID},
		{"leading space member", "g", []string{" " + secret}, ErrInvalidMemberID},
		{"trailing tab member", "g", []string{"u1", secret + "\t"}, ErrInvalidMemberID},
		{"unicode space member", "g", []string{secret + "\u00a0"}, ErrInvalidMemberID},
		{"invalid utf8 member", "g", []string{"\xff" + secret}, ErrInvalidMemberID},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Marshal(tc.group, tc.members)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if got != nil {
				t.Fatalf("expected nil output, got %q", got)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("error leaks ID value: %v", err)
			}
		})
	}
}

func TestMarshalCaseSensitiveDedupAndOrder(t *testing.T) {
	got, err := Marshal("g", []string{"b", "B", "a", "b", "A", "a", "b"})
	if err != nil {
		t.Fatal(err)
	}
	want := "{\n  \"schema_version\": \"1\",\n  \"group_id\": \"g\",\n  \"member_ids\": [\n    \"A\",\n    \"B\",\n    \"a\",\n    \"b\"\n  ]\n}\n"
	if string(got) != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

func TestMarshalInnerWhitespaceKept(t *testing.T) {
	got, err := Marshal("g", []string{"a b"})
	if err != nil || !strings.Contains(string(got), `"a b"`) {
		t.Fatalf("got %q, err %v", got, err)
	}
}

func TestMarshalDoesNotMutateInput(t *testing.T) {
	in := []string{"b", "a", "b", "c"}
	want := append([]string(nil), in...)
	if _, err := Marshal("g", in); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, want) {
		t.Fatalf("input mutated: %v, want %v", in, want)
	}
}
