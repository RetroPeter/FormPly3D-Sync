package syncer

import (
	"strings"
	"testing"
)

func TestMarkedName(t *testing.T) {
	const mark = " (Konflikt 2026-12-24 09-30-00)"
	for rel, want := range map[string]string{
		"Teil.formply": "Teil" + mark + ".formply",
		"v1.0/Halter":  "v1.0/Halter" + mark,
		"a/.jsonl":     "a/.jsonl" + mark,
	} {
		if got := markedName(rel, mark); got != want {
			t.Errorf("%s: %s", rel, got)
		}
	}
	for _, c := range []string{"x", "ü", "模", "🔩"} {
		for _, ext := range []string{".stl", ".formply", "", ".kein Dateityp, nur ein Punkt mitten im Namen"} {
			for n := 1; n <= 255; n++ {
				name := strings.Repeat(c, n) + ext
				got, ok := strings.CutPrefix(markedName("Teile/"+name, mark), "Teile/")
				if !ok || len(got) > max(safeName, len(name)) || !strings.HasPrefix(got, c) || !strings.Contains(got, mark) ||
					len(ext) <= 32 && !strings.HasSuffix(got, mark+ext) {
					t.Fatalf("%q: %q", name, got)
				}
			}
		}
	}
}

// A copy whose name cannot exist here must end in an error, not in an endless search.
func TestConflictNameEnds(t *testing.T) {
	s := &Syncer{Dir: t.TempDir()}
	if got := s.conflictName(strings.Repeat("x", 5000), ""); !strings.Contains(got, "(Konflikt ") {
		t.Fatal(got)
	}
}
