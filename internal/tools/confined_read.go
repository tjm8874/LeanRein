package tools

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/tjm8874/LeanRein/internal/principal"
)

var ErrFileMissing = errors.New("workspace file missing")

// ReadFileConfined reads a workspace-relative regular file strictly inside `os.OpenRoot`,
// walking intermediate directories fd-by-fd via `os.Root.OpenRoot(seg)` to eliminate TOCTOU
// symlink swaps (#41, #31, #96), rejecting symlinks, hardlinks, forbidden secret paths,
// and non-regular files, bounded to `maxBytes`.
func ReadFileConfined(workspaceRoot, relPath string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = 128 << 10
	}
	clean := filepath.ToSlash(filepath.Clean(strings.TrimSpace(relPath)))
	if clean == "" || clean == "." || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") || strings.Contains(clean, "\x00") {
		return nil, fmt.Errorf("%w: invalid workspace-relative path %q", ErrForbiddenTarget, relPath)
	}
	if principal.IsForbiddenSecretPath(clean) {
		return nil, fmt.Errorf("%w: forbidden secret path %q", ErrForbiddenTarget, relPath)
	}
	root, err := os.OpenRoot(workspaceRoot)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	segs := strings.Split(clean, "/")
	curRoot := root
	var openedRoots []*os.Root
	defer func() {
		for i := len(openedRoots) - 1; i >= 0; i-- {
			_ = openedRoots[i].Close()
		}
	}()
	curPath := ""
	for i, seg := range segs {
		if curPath == "" {
			curPath = seg
		} else {
			curPath = curPath + "/" + seg
		}
		if principal.IsForbiddenSecretPath(curPath) {
			return nil, fmt.Errorf("%w: forbidden secret component %q", ErrForbiddenTarget, curPath)
		}
		fi, lErr := curRoot.Lstat(seg)
		if errors.Is(lErr, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %w", ErrFileMissing, lErr)
		}
		if lErr != nil {
			return nil, lErr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: symlink disallowed in confined read (%s)", ErrForbiddenTarget, curPath)
		}
		if i < len(segs)-1 {
			nextRoot, rErr := curRoot.OpenRoot(seg)
			if rErr != nil {
				return nil, fmt.Errorf("%w: confined dir open %s: %v", ErrForbiddenTarget, curPath, rErr)
			}
			// (#109) Verify the opened directory fd matches the Lstat'd directory (eliminates Lstat->OpenRoot symlink swap)
			dirStat, sErr := nextRoot.Stat(".")
			if sErr != nil || !os.SameFile(fi, dirStat) {
				_ = nextRoot.Close()
				return nil, fmt.Errorf("%w: directory changed between lstat and open (%s)", ErrForbiddenTarget, curPath)
			}
			openedRoots = append(openedRoots, nextRoot)
			curRoot = nextRoot
		}
	}
	leaf := segs[len(segs)-1]
	fi, err := curRoot.Lstat(leaf)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: non-regular file %q rejected", ErrForbiddenTarget, clean)
	}
	if fileLinkCount(fi) > 1 {
		return nil, fmt.Errorf("%w: hardlinked file %q (nlink>1) rejected", ErrForbiddenTarget, clean)
	}
	f, err := curRoot.Open(leaf)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fStat, sErr := f.Stat(); sErr != nil || !os.SameFile(fi, fStat) || fileLinkCount(fStat) > 1 || fileLinkCountFile(f) != 1 {
		return nil, fmt.Errorf("%w: file changed or hardlinked between lstat and open", ErrForbiddenTarget)
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}
