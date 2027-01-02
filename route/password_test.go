package route

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/IceWhaleTech/CasaOS-UserService/pkg/config"
	"github.com/IceWhaleTech/CasaOS-UserService/pkg/utils/encryption"
	"github.com/IceWhaleTech/CasaOS-UserService/service"
	model2 "github.com/IceWhaleTech/CasaOS-UserService/service/model"
)

func call(t *testing.T, router http.Handler, method, path, token string, body map[string]string) (success int, raw string) {
	t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", token)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	var res struct {
		Success int `json:"success"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("%s %s: %d %q", method, path, rec.Code, rec.Body.String())
	}
	return res.Success, rec.Body.String()
}

func stored() string { return service.MyService.User().GetUserAllInfoByName("admin").Password }

func noSecrets(t *testing.T, body string) {
	t.Helper()
	if strings.Contains(body, `"password"`) || strings.Contains(body, "$2a$") {
		t.Fatalf("password field in response: %s", body)
	}
}

func TestLoginUpgradesMD5Hash(t *testing.T) {
	_, token := newTestRouter(t)
	router := InitRouter()

	const md5 = "482c811da5d5b4bc6d497ffa98491e38" // MD5("password123")
	service.MyService.User().CreateUser(model2.UserDBModel{Username: "admin", Password: md5, Role: "admin"})
	login := func(pwd string) (int, string) {
		return call(t, router, http.MethodPost, "/v1/users/login", "", map[string]string{"username": "admin", "password": pwd})
	}

	if code, _ := login("password124"); code == http.StatusOK || stored() != md5 {
		t.Fatalf("wrong password: code=%d, hash changed=%v", code, stored() != md5)
	}
	code, body := login("password123")
	if code != http.StatusOK {
		t.Fatalf("md5 login: %s", body)
	}
	noSecrets(t, body)
	upgraded := stored()
	if ok, legacy := encryption.CheckPassword(upgraded, "password123"); !ok || legacy {
		t.Fatal("hash not upgraded to bcrypt")
	}
	if code, body := login("password123"); code != http.StatusOK || stored() != upgraded {
		t.Fatalf("bcrypt login: %s", body)
	}

	// changing the password: same minimum length as registration, bcrypt stored
	change := func(old, pwd string) (int, string) {
		return call(t, router, http.MethodPut, "/v1/users/current/password", token, map[string]string{"old_password": old, "password": pwd})
	}
	if code, body := change("password123", "12345"); code == http.StatusOK || stored() != upgraded {
		t.Fatalf("5 character password accepted: %s", body)
	}
	if code, _ := change("nope", "newpassword"); code == http.StatusOK || stored() != upgraded {
		t.Fatal("wrong old password accepted")
	}
	code, body = change("password123", "newpassword")
	if code != http.StatusOK {
		t.Fatalf("change: %s", body)
	}
	noSecrets(t, body)
	if ok, legacy := encryption.CheckPassword(stored(), "newpassword"); !ok || legacy {
		t.Fatal("changed password not stored as bcrypt")
	}

	// editing the profile must not echo a password back
	_, body = call(t, router, http.MethodPut, "/v1/users/current", token, map[string]string{"nickname": "n", "password": "echo-me"})
	noSecrets(t, body)
}

func TestRegisterStoresBcryptAndPrivateDir(t *testing.T) {
	newTestRouter(t)
	config.AppInfo.UserDataPath = t.TempDir()
	service.UserRegisterHash["k"] = "k"

	code, body := call(t, InitRouter(), http.MethodPost, "/v1/users/register", "", map[string]string{"username": "admin", "password": "password123", "key": "k"})
	if code != http.StatusOK {
		t.Fatalf("register: %s", body)
	}
	if ok, legacy := encryption.CheckPassword(stored(), "password123"); !ok || legacy {
		t.Fatal("not stored as bcrypt")
	}
	info, err := os.Stat(config.AppInfo.UserDataPath + "/1")
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("user data dir: %v %v", info.Mode(), err)
	}
}
