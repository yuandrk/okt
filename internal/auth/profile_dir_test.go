//go:build unix

package auth

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func okProfile(t *testing.T) Profile {
	t.Helper()
	p, err := NewProfile("https://dev-1.okta.com", synthID)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestProfileDirUnsafeModesRejected(t *testing.T) {
	for _, mode := range []os.FileMode{0o770, 0o707, 0o777, 0o720, 0o702} {
		root := t.TempDir()
		dir := filepath.Join(root, "oktool")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		st := FileProfileStore{Path: filepath.Join(dir, "profile.json")}
		if _, err := st.Load(); !errors.Is(err, ErrProfileWrite) {
			t.Errorf("%v Load: %v", mode, err)
		}
		if err := st.Save(okProfile(t)); !errors.Is(err, ErrProfileWrite) {
			t.Errorf("%v Save: %v", mode, err)
		}
		if err := st.Preflight(); !errors.Is(err, ErrProfileWrite) {
			t.Errorf("%v Preflight: %v", mode, err)
		}
		if fi, err := os.Stat(dir); err != nil {
			t.Fatal(err)
		} else if fi.Mode().Perm() != mode {
			t.Errorf("mode changed to %v", fi.Mode().Perm())
		}
		if _, err := os.Stat(st.Path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%v: expected missing profile, got %v", mode, err)
		}
	}
}

func TestProfileDirSymlinkRejected(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	st := FileProfileStore{Path: filepath.Join(link, "profile.json")}
	if _, err := st.Load(); !errors.Is(err, ErrProfileWrite) {
		t.Errorf("Load: %v", err)
	}
	if err := st.Save(okProfile(t)); !errors.Is(err, ErrProfileWrite) {
		t.Errorf("Save: %v", err)
	}
	if err := st.Preflight(); !errors.Is(err, ErrProfileWrite) {
		t.Errorf("Preflight: %v", err)
	}
}

type foreignDir struct{ os.FileInfo }

func (fi foreignDir) Sys() any {
	st := *fi.FileInfo.Sys().(*syscall.Stat_t)
	st.Uid ^= 1
	return &st
}

func TestProfileDirOwnerMismatch(t *testing.T) {
	fi, err := os.Lstat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !dirSafe(fi) || dirSafe(foreignDir{fi}) {
		t.Fatal("expected only the current user's directory to pass")
	}
}

func TestProfileDirNormalAndMissing(t *testing.T) {
	root := t.TempDir()
	st := FileProfileStore{Path: filepath.Join(root, "oktool", "profile.json")}
	if _, err := st.Load(); !errors.Is(err, ErrNoProfile) {
		t.Fatalf("missing dir Load: %v", err)
	}
	if err := st.Preflight(); err != nil {
		t.Fatalf("missing dir Preflight: %v", err)
	}
	if err := st.Save(okProfile(t)); err != nil {
		t.Fatal(err)
	}
	if err := st.Preflight(); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Load(); err != nil || got.ClientID != synthID {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestOpenProfileFileDoesNotFollowSymlink(t *testing.T) {
	dir := t.TempDir()
	st := FileProfileStore{Path: filepath.Join(dir, "profile.json")}
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, st.Path); err != nil {
		t.Fatal(err)
	}
	if f, err := openProfileFile(st.Path); err == nil {
		f.Close()
		t.Fatal("followed symlink")
	}
	if _, err := st.Load(); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("symlink: %v", err)
	}
}
