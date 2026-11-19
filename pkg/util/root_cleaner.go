/*
Copyright 2026 Google LLC

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package util

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/pkg/errors"
	"github.com/sirupsen/logrus"
)

// keptDir is a directory that a cleaning of the root leaves in place, with the
// mode and the owner it had when the root was looked at.
type keptDir struct {
	path     string
	mode     os.FileMode
	uid, gid int
}

// RootCleaner looks at root as it is now, and returns a function that removes
// from it what an image extraction adds to it afterwards. An extraction that
// failed is undone with it before the image is extracted again.
//
// The function deletes everything in root except the ignored paths, which an
// extraction does not write to, and the directories that lead to them.
// DeleteFilesystem does as much. But those directories, and root itself, are
// not ignored, and an extraction can change their mode and owner, replace one
// of them with a file or a symbolic link, or create one that did not exist. So
// the function keeps only those that are directories now, puts each of them
// back to the mode and the owner it has now, makes it a directory again if it
// no longer is one, and deletes the others.
//
// What an extraction deleted is not brought back.
//
// RootCleaner sets the ignore list of this package anew, as an extraction
// does: what a VOLUME command added to the list is gone from it afterwards.
// So it is for a caller that extracts an image next, not for the middle of a
// stage.
func RootCleaner(root string) (func() error, error) {
	// An extraction starts from this ignore list. Look at root with the same
	// one, and keep it: the cleaning must not depend on what a failed
	// extraction left of it.
	if err := InitIgnoreList(); err != nil {
		return nil, errors.Wrap(err, "initializing filesystem ignore list")
	}
	ignored := append([]IgnoreListEntry{}, ignorelist...)
	isIgnored := func(path string) bool {
		for _, entry := range ignored {
			if entry.ignores(path) {
				return true
			}
		}
		return false
	}
	// leadsToIgnored is the test DeleteFilesystem uses for what it keeps.
	leadsToIgnored := func(path string) bool {
		for _, entry := range ignored {
			if entry.isBelow(path) {
				return true
			}
		}
		return false
	}

	// The directories to keep, each one after its parent.
	root = filepath.Clean(root)
	var kept []keptDir
	isKept := map[string]bool{}
	var look func(dir string) error
	look = func(dir string) error {
		fi, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", dir)
		}
		stat, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("can't convert fs.FileInfo of %v to linux syscall.Stat_t", dir)
		}
		kept = append(kept, keptDir{path: dir, mode: fi.Mode(), uid: int(stat.Uid), gid: int(stat.Gid)})
		isKept[dir] = true

		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			path := filepath.Join(dir, entry.Name())
			// entry.IsDir is false for a symbolic link to a directory.
			if !entry.IsDir() || isIgnored(path) || !leadsToIgnored(path) {
				continue
			}
			if err := look(path); err != nil {
				return err
			}
		}
		return nil
	}
	if err := look(root); err != nil {
		return nil, errors.Wrap(err, "looking at the root filesystem")
	}

	return func() error {
		logrus.Info("Deleting what the failed extraction left in the filesystem...")
		// First the directories that stay, each one after its parent.
		for _, dir := range kept {
			if err := restoreKeptDir(dir, dir.path == root); err != nil {
				return err
			}
		}
		// Then everything else in them goes, except the ignored paths.
		for _, dir := range kept {
			entries, err := os.ReadDir(dir.path)
			if err != nil {
				return err
			}
			for _, entry := range entries {
				path := filepath.Join(dir.path, entry.Name())
				if isIgnored(path) || isKept[path] {
					continue
				}
				if err := os.RemoveAll(path); err != nil {
					return err
				}
			}
		}
		return nil
	}, nil
}

// restoreKeptDir makes dir.path a directory with the mode and the owner that
// dir holds. Nothing is followed: a symbolic link at dir.path is removed, not
// its target.
func restoreKeptDir(dir keptDir, isRoot bool) error {
	perm := dir.mode & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)

	fi, err := os.Lstat(dir.path)
	switch {
	case err == nil && fi.IsDir():
		stat, ok := fi.Sys().(*syscall.Stat_t)
		if ok && fi.Mode() == dir.mode && int(stat.Uid) == dir.uid && int(stat.Gid) == dir.gid {
			return nil
		}
	case err == nil:
		// Something else took the directory's place.
		if isRoot {
			return fmt.Errorf("%s is not a directory any more", dir.path)
		}
		if err := os.Remove(dir.path); err != nil {
			return err
		}
		if err := os.Mkdir(dir.path, perm.Perm()); err != nil {
			return err
		}
	case os.IsNotExist(err):
		if err := os.Mkdir(dir.path, perm.Perm()); err != nil {
			return err
		}
	default:
		return err
	}

	// Chmod comes last, because chown clears the setuid and setgid bits.
	if err := os.Lchown(dir.path, dir.uid, dir.gid); err != nil {
		return err
	}
	return os.Chmod(dir.path, perm)
}
