package safefile

import (
	"os"
	"path/filepath"
)

// Glob returns the paths below dir that match the pattern elements, one per
// directory level, in name order. Unlike filepath.Glob it takes dir literally,
// so a home directory such as "/home/me [work]" works. Escaping dir would not
// do: filepath.Match has no escape character on Windows. Directories that
// cannot be read are skipped, as filepath.Glob does.
func Glob(dir string, elems ...string) ([]string, error) {
	paths := []string{dir}
	for _, elem := range elems {
		var next []string
		for _, p := range paths {
			entries, _ := os.ReadDir(p)
			for _, e := range entries {
				ok, err := filepath.Match(elem, e.Name())
				if err != nil {
					return nil, err
				}
				if ok {
					next = append(next, filepath.Join(p, e.Name()))
				}
			}
		}
		paths = next
	}
	return paths, nil
}
