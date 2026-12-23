package safefile

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestGlob(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{"x[ab]/one/2.json", "x[ab]/one/1.json", "x[ab]/two/3.json", "x[ab]/one/n.txt", "x[ab]/file", "xa/one/9.json"} {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(root, "x[ab]")
	if err := os.Symlink(filepath.Join(dir, "two"), filepath.Join(dir, "zlink")); err != nil {
		t.Fatal(err)
	}
	in := func(rels ...string) []string {
		var out []string
		for _, r := range rels {
			out = append(out, filepath.Join(dir, r))
		}
		return out
	}
	for _, tc := range []struct {
		elems []string
		want  []string
	}{
		{[]string{"*", "*.json"}, in("one/1.json", "one/2.json", "two/3.json", "zlink/3.json")},
		{[]string{"one", "*.txt"}, in("one/n.txt")},
		{[]string{"none", "*"}, nil},
		{[]string{"file", "*"}, nil},
	} {
		got, err := Glob(dir, tc.elems...)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("Glob(%q) = %q, %v; want %q", tc.elems, got, err, tc.want)
		}
	}
	if got, err := Glob(filepath.Join(root, "missing"), "*"); err != nil || got != nil {
		t.Errorf("missing dir: %q, %v", got, err)
	}
	if _, err := Glob(dir, "["); err == nil {
		t.Error("bad pattern: no error")
	}
}
