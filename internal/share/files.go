package share

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ResolveRel resolves a guest-supplied relative path inside a file
// share's root (R73). The result never escapes the root: ".." and
// absolute paths are refused, and symlinks that point outside are
// refused too (the final target is evaluated, not just the lexical
// path). An empty rel is the root itself.
func ResolveRel(root, rel string) (string, error) {
	if filepath.IsAbs(rel) {
		return "", fmt.Errorf("share: path %q must be relative", rel)
	}
	clean := filepath.Clean(filepath.Join(root, rel))
	if clean != root && !strings.HasPrefix(clean, root+string(filepath.Separator)) {
		return "", fmt.Errorf("share: path %q escapes the share", rel)
	}
	// A symlink inside the share that points outside is still an
	// escape. EvalSymlinks fails when the final component does not
	// exist yet, so evaluate the longest existing ancestor and
	// re-append the remainder before re-checking.
	if err := checkNoEscape(root, clean); err != nil {
		return "", err
	}
	return clean, nil
}

// checkNoEscape evaluates the longest existing ancestor of clean
// (clean itself when it exists) and refuses when the evaluated path
// leaves the evaluated root.
func checkNoEscape(root, clean string) error {
	evalRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return fmt.Errorf("share: evaluate share root: %w", err)
	}
	// Walk up from clean to the deepest existing path.
	cur := clean
	var tail []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return fmt.Errorf("share: path %q escapes the share", clean)
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
	}
	eval, err := filepath.EvalSymlinks(cur)
	if err != nil {
		return fmt.Errorf("share: evaluate path: %w", err)
	}
	for _, part := range tail {
		eval = filepath.Join(eval, part)
	}
	if eval != evalRoot && !strings.HasPrefix(eval, evalRoot+string(filepath.Separator)) {
		return fmt.Errorf("share: path %q escapes the share", clean)
	}
	return nil
}

// FileEntry is one directory entry in a file share.
type FileEntry struct {
	Name  string
	IsDir bool
	Size  int64
}

// ListDir lists a directory inside a file share (root already
// resolved by the caller). Entries are sorted by name, directories
// first is left to the caller — this returns readdir order sorted
// by name for a stable listing.
func ListDir(path string) ([]FileEntry, error) {
	ents, err := os.ReadDir(path)
	if err != nil {
		return nil, fmt.Errorf("share: list %q: %w", path, err)
	}
	out := make([]FileEntry, 0, len(ents))
	for _, e := range ents {
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, FileEntry{Name: e.Name(), IsDir: e.IsDir(), Size: fi.Size()})
	}
	return out, nil
}

// MaxChunk is the largest file chunk FetchShareFileChunk serves.
const MaxChunk = 1 << 20

var errIsDir = errors.New("share: path is a directory")

// ReadChunk reads up to length bytes of a file at offset, capped at
// MaxChunk. A directory is an error, never an empty read.
func ReadChunk(path string, offset, length int64) ([]byte, int64, error) {
	if length <= 0 || length > MaxChunk {
		length = MaxChunk
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, fmt.Errorf("share: open %q: %w", path, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, 0, fmt.Errorf("share: stat %q: %w", path, err)
	}
	if fi.IsDir() {
		return nil, 0, errIsDir
	}
	if offset < 0 || offset > fi.Size() {
		return nil, fi.Size(), fmt.Errorf("share: offset %d out of range for %q (%d bytes)", offset, path, fi.Size())
	}
	buf := make([]byte, length)
	n, err := f.ReadAt(buf, offset)
	if err != nil && n == 0 {
		return nil, fi.Size(), fmt.Errorf("share: read %q: %w", path, err)
	}
	return buf[:n], fi.Size(), nil
}
