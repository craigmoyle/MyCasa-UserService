package sqlite

import (
	"os"
	"testing"

	"github.com/IceWhaleTech/CasaOS-UserService/pkg/utils/encryption"
	"github.com/IceWhaleTech/CasaOS-UserService/service"
)

// Opens a user.db written by the previous released binary (v0.4.8) with the current sqlite driver/gorm.
// Set OLD_USER_DB to a copy of /var/lib/casaos/db/user.db and OLD_USER_DB_USER / OLD_USER_DB_PASSWORD to a
// user in it; the fixture is not committed because it holds real data on a real machine.
func TestOpenDBFromPreviousRelease(t *testing.T) {
	src, username, password := os.Getenv("OLD_USER_DB"), os.Getenv("OLD_USER_DB_USER"), os.Getenv("OLD_USER_DB_PASSWORD")
	if src == "" {
		t.Skip("OLD_USER_DB not set")
	}

	dir := t.TempDir()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/user.db", data, 0o600); err != nil {
		t.Fatal(err)
	}

	users := service.NewUserService(GetDb(dir))

	if users.GetUserCount() < 1 {
		t.Fatal("no users read from the old DB")
	}

	user := users.GetUserAllInfoByName(username)
	if user.Id == 0 || user.Password != encryption.GetMD5ByStr(password) {
		t.Fatalf("existing user does not read back: id=%d", user.Id)
	}

	if users.GetUserInfoByUserName(username).Id != user.Id {
		t.Fatal("user lookup by name failed")
	}
}
