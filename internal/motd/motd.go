// Package motd counts sensitive commands for the shell start-up reminder,
// fast enough to run on every new terminal.
//
// Results are cached per history file in <state>/cache.json, keyed by real
// path, size, modification time and file identity. When a file only grew and
// the 4 KiB before the previously scanned end are unchanged, only the new
// records are scanned. The cache holds counts and hashes, never commands.
package motd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/devops247-online/shellclear/internal/history"
	"github.com/devops247-online/shellclear/internal/rules"
	"github.com/devops247-online/shellclear/internal/safefile"
	"github.com/devops247-online/shellclear/internal/scan"
)

// CacheName is the cache file inside the state directory.
const CacheName = "cache.json"

const (
	cacheVersion = 1
	windowSize   = 4096
)

type cacheEntry struct {
	Size     int64  `json:"size"`
	MtimeNS  int64  `json:"mtime_ns"`
	FileID   string `json:"file_id,omitempty"`
	Scanned  int64  `json:"scanned_bytes"`
	TailHash string `json:"tail_sha256"`
	Count    int    `json:"count"`
}

type cacheFile struct {
	Version   int                    `json:"version"`
	RulesHash string                 `json:"rules_hash"`
	Files     map[string]*cacheEntry `json:"files"`
}

// Checker counts sensitive commands using the cache.
type Checker struct {
	Scanner   *scan.Scanner
	StateDir  string
	RulesHash string // changes whenever rules, ignores or the allow list change
}

// Stats says how each file was handled; used by tests and --verbose.
type Stats struct {
	Hits, Incremental, Full int
}

// result is the outcome of checking one file.
type result struct {
	n     int
	how   method
	entry *cacheEntry
	err   error
}

// Count returns the number of commands with secrets across files. A file that
// cannot be checked does not hide the others: the count covers the rest, and
// the error joins every failure.
//
// Files are checked concurrently; the cache is only read while they run and
// updated afterwards in file order, so the result does not depend on
// scheduling. A path listed twice is checked once.
func (c *Checker) Count(files []history.File) (int, Stats, error) {
	cache := c.load()
	first := map[string]int{}
	var unique []int
	for i, f := range files {
		if _, dup := first[f.RealPath]; !dup {
			first[f.RealPath] = i
			unique = append(unique, i)
		}
	}
	results := c.checkAll(files, unique, cache)

	var st Stats
	total := 0
	var errs []error
	for i, f := range files {
		r := results[first[f.RealPath]]
		again := first[f.RealPath] != i
		if r.err != nil {
			if !again {
				errs = append(errs, r.err)
			}
			continue
		}
		if again {
			r.how = hit // the first listing already updated the cache
		}
		st.add(r.how)
		if r.entry != nil && !again {
			cache.Files[f.RealPath] = r.entry
		}
		total += r.n
	}
	dropped := cache.keepOnly(first)
	if dropped || st.Incremental+st.Full > 0 {
		c.save(cache)
	}
	return total, st, errors.Join(errs...)
}

// checkAll checks the files at the given indexes concurrently. The results
// are indexed like files.
func (c *Checker) checkAll(files []history.File, indexes []int, cache *cacheFile) []result {
	results := make([]result, len(files))
	mem := scan.NewBudget(scan.MaxInFlightBytes)
	var next atomic.Int64
	var wg sync.WaitGroup
	for w := min(c.Scanner.Parallelism(), len(indexes)); w > 0; w-- {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				k := int(next.Add(1) - 1)
				if k >= len(indexes) {
					return
				}
				i := indexes[k]
				var r result
				r.n, r.how, r.entry, r.err = c.countFile(files[i], cache.Files[files[i].RealPath], mem)
				results[i] = r
			}
		}()
	}
	wg.Wait()
	return results
}

func (s *Stats) add(how method) {
	switch how {
	case hit:
		s.Hits++
	case incremental:
		s.Incremental++
	default:
		s.Full++
	}
}

// keepOnly drops the entries of files that are not in paths and reports
// whether there were any.
func (cf *cacheFile) keepOnly(paths map[string]int) bool {
	dropped := false
	for p := range cf.Files {
		if _, ok := paths[p]; !ok {
			delete(cf.Files, p)
			dropped = true
		}
	}
	return dropped
}

type method int

const (
	hit method = iota
	incremental
	full
)

// countFile checks one file against its cache entry e (nil when there is
// none) and returns the count and the new cache entry (nil on a cache hit).
// It takes the file's size from mem while it reads, which covers both a full
// and an incremental read.
func (c *Checker) countFile(f history.File, e *cacheEntry, mem *scan.Budget) (int, method, *cacheEntry, error) {
	fi, err := os.Stat(f.RealPath)
	if err != nil {
		return 0, full, nil, err
	}
	id := fileID(fi)
	if e != nil && e.Size == fi.Size() && e.MtimeNS == fi.ModTime().UnixNano() && e.FileID == id {
		return e.Count, hit, nil, nil
	}
	codec, err := history.CodecFor(f.Shell)
	if err != nil {
		return 0, full, nil, err
	}

	fh, err := os.Open(f.RealPath)
	if err != nil {
		return 0, full, nil, err
	}
	defer fh.Close()
	defer mem.Release(mem.Acquire(fi.Size()))

	if e != nil && e.FileID == id && fi.Size() > e.Scanned && e.Scanned > 0 {
		start := max(0, e.Scanned-windowSize)
		buf := make([]byte, fi.Size()-start)
		if _, err := fh.ReadAt(buf, start); err == nil || errors.Is(err, io.EOF) {
			window := buf[:e.Scanned-start]
			if hashBytes(window) == e.TailHash {
				tail := buf[e.Scanned-start:]
				n, done := c.scan(codec, tail)
				scanned := e.Scanned + done
				return e.Count + n, incremental, &cacheEntry{
					Size: fi.Size(), MtimeNS: fi.ModTime().UnixNano(), FileID: id,
					Scanned: scanned, TailHash: hashBytes(buf[max(0, scanned-windowSize-start) : scanned-start]),
					Count: e.Count + n,
				}, nil
			}
		}
	}

	data, err := io.ReadAll(fh)
	if err != nil {
		return 0, full, nil, err
	}
	n, done := c.scan(codec, data)
	return n, full, &cacheEntry{
		Size: fi.Size(), MtimeNS: fi.ModTime().UnixNano(), FileID: id,
		Scanned: done, TailHash: hashBytes(data[max(0, done-windowSize):done]), Count: n,
	}, nil
}

// scan counts findings in the complete records of data and returns how many
// bytes those records span. A last record that may still grow (no final
// newline, or a continuation) is left for the next run.
func (c *Checker) scan(codec history.Codec, data []byte) (int, int64) {
	entries := codec.Parse(data)
	complete := len(entries)
	if complete > 0 && !finished(codec.Shell(), entries[complete-1].Raw) {
		complete--
	}
	findings := c.Scanner.ScanEntries(entries[:complete])
	var done int64
	for _, e := range entries[:complete] {
		done += int64(len(e.Raw))
	}
	return len(findings), done
}

func finished(s history.Shell, raw []byte) bool {
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return false
	}
	body := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	switch s {
	case history.Zsh:
		return !strings.HasSuffix(body, `\`)
	case history.PowerShell:
		return !strings.HasSuffix(body, "`")
	}
	return true
}

func hashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (c *Checker) path() string { return filepath.Join(c.StateDir, CacheName) }

func (c *Checker) load() *cacheFile {
	fresh := &cacheFile{Version: cacheVersion, RulesHash: c.RulesHash, Files: map[string]*cacheEntry{}}
	b, err := os.ReadFile(c.path())
	if err != nil {
		return fresh
	}
	var cf cacheFile
	if json.Unmarshal(b, &cf) != nil || cf.Version != cacheVersion || cf.RulesHash != c.RulesHash || cf.Files == nil {
		return fresh
	}
	return &cf
}

// save writes the cache; failures are ignored because the cache is only an
// optimization.
func (c *Checker) save(cf *cacheFile) {
	b, err := json.Marshal(cf)
	if err != nil {
		return
	}
	if safefile.MkdirPrivate(c.StateDir) != nil {
		return
	}
	_ = safefile.WriteAtomic(c.path(), b, 0o600)
}

// Invalidate deletes the cache; commands that rewrite history call it.
func Invalidate(stateDir string) {
	_ = os.Remove(filepath.Join(stateDir, CacheName))
}

// RulesHash fingerprints everything that affects detection results.
func RulesHash(version string, set *rules.Set, allow []string) string {
	h := sha256.New()
	write := func(parts ...string) {
		for _, p := range parts {
			h.Write([]byte(p))
			h.Write([]byte{0})
		}
	}
	write("v", version)
	for _, r := range set.Rules() {
		write(r.ID, r.Test, strconv.Itoa(r.SecretGroup), r.Severity.String(), strings.Join(r.Keywords, ","))
	}
	sorted := append([]string(nil), allow...)
	sort.Strings(sorted)
	write(sorted...)
	return hex.EncodeToString(h.Sum(nil))
}
