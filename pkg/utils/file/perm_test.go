package file

import (
	"os"
	"path/filepath"
	"testing"
)

func perm(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestMkDirAndPrivateFile(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "parent", "db")
	if err := MkDir(dir); err != nil {
		t.Fatal(err)
	}
	if perm(t, dir) != 0o700 || perm(t, filepath.Dir(dir)) != 0o755 {
		t.Fatalf("new: dir %o parent %o", perm(t, dir), perm(t, filepath.Dir(dir)))
	}

	db := filepath.Join(dir, "x.db")
	if err := PrivateFile(db); err != nil || perm(t, db) != 0o600 {
		t.Fatalf("new file: %v", err)
	}

	// an existing box
	os.Chmod(dir, 0o777)
	os.WriteFile(db, []byte("data"), 0o600)
	os.Chmod(db, 0o644)
	if err := MkDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := PrivateFile(db); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(db); perm(t, dir) != 0o700 || perm(t, db) != 0o600 || string(data) != "data" {
		t.Fatalf("existing: dir %o file %o %q", perm(t, dir), perm(t, db), data)
	}
}

func TestTightenUserDataDirs(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	for _, name := range []string{"1", "12", "www"} {
		os.Mkdir(filepath.Join(root, name), 0o700)
		os.Chmod(filepath.Join(root, name), 0o777)
	}
	os.Chmod(outside, 0o777)
	os.Symlink(outside, filepath.Join(root, "2"))

	TightenUserDataDirs(root)

	for name, want := range map[string]os.FileMode{"1": 0o700, "12": 0o700, "www": 0o777, "2": 0o777} {
		if got := perm(t, filepath.Join(root, name)); got != want {
			t.Errorf("%s: %o, want %o", name, got, want)
		}
	}
}
