package sqlite

import (
	"context"
	"os"
	"testing"

	"gorm.io/gorm"
)

// GetDb caches the handle, so one test covers both the modes of an existing box and the logger.
func TestGetDbIsPrivate(t *testing.T) {
	gdb = nil
	dir := t.TempDir() + "/db"
	os.Mkdir(dir, 0o700)
	os.Chmod(dir, 0o777)
	os.WriteFile(dir+"/user.db", nil, 0o600)
	os.Chmod(dir+"/user.db", 0o644)

	db := GetDb(dir)

	for path, want := range map[string]os.FileMode{dir: 0o700, dir + "/user.db": 0o600} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: %v, want %o (%v)", path, info.Mode(), want, err)
		}
	}

	// failed and slow statements are logged; their values (password hashes) must not be
	filter, ok := db.Logger.(gorm.ParamsFilter)
	if !ok {
		t.Fatal("logger cannot filter parameters")
	}
	if _, params := filter.ParamsFilter(context.Background(), "UPDATE o_users SET password=?", "hash"); len(params) != 0 {
		t.Fatalf("SQL parameters are logged: %v", params)
	}
}
