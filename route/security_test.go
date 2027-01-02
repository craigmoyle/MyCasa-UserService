package route

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/IceWhaleTech/CasaOS-Common/external"
	"github.com/IceWhaleTech/CasaOS-Common/utils/jwt"
	"github.com/IceWhaleTech/CasaOS-Common/utils/logger"
	"github.com/IceWhaleTech/CasaOS-UserService/pkg/config"
	"github.com/IceWhaleTech/CasaOS-UserService/pkg/utils/encryption"
	"github.com/IceWhaleTech/CasaOS-UserService/service"
	model2 "github.com/IceWhaleTech/CasaOS-UserService/service/model"
	"golang.org/x/net/websocket"
)

func init() { logger.LogInitConsoleOnly() }

const pngBytes = "\x89PNG\r\n\x1a\nrest"

func send(router http.Handler, method, path, token string, body map[string]string, remote, xff string) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", token)
	}
	if remote != "" {
		req.RemoteAddr = remote
	}
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// The UI sends no token for avatar (login page) and wallpaper (CSS url), so only what is served is restricted.
func TestUserImageServesOnlyImagesInUserFolders(t *testing.T) {
	newTestRouter(t)
	router := InitRouter()

	base := t.TempDir()
	root := filepath.Join(base, "casaos")
	config.AppInfo.UserDataPath = root
	write := func(path, data string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	link := func(target, path string) string {
		t.Helper()
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		return path
	}

	outside := write(filepath.Join(base, "outside.png"), pngBytes)
	avatar := write(root+"/1/avatar.png", pngBytes)
	wallpaper := write(root+"/1/wallpaper.jpg", "\xff\xd8\xff\xe0rest")
	disguised := write(root+"/1/page.html", pngBytes)

	get := func(path string) *httptest.ResponseRecorder {
		return send(router, http.MethodGet, "/v1/users/image?path="+url.QueryEscape(path)+"&time=1", "", nil, "", "")
	}

	for path, contentType := range map[string]string{avatar: "image/png", wallpaper: "image/jpeg", disguised: "image/png"} {
		rec := get(path)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != contentType || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: %d %v", path, rec.Code, rec.Header())
		}
	}

	for name, path := range map[string]string{
		"not an image":                write(root+"/1/system.json", `{"secret":1}`),
		"html named png":              write(root+"/1/evil.png", "<html><script>x</script>"),
		"database folder":             write(root+"/db/user.png", pngBytes),
		"digit-prefixed folder":       write(root+"/1x/a.png", pngBytes),
		"root itself":                 write(root+"/a.png", pngBytes),
		"outside":                     outside,
		"sibling prefix":              write(root+"-other/1/a.png", pngBytes),
		"traversal":                   root + "/1/../../outside.png",
		"relative":                    "1/avatar.png",
		"symlink out":                 link(outside, root+"/1/link.png"),
		"relative symlink out":        link("../../outside.png", root+"/1/rel.png"),
		"symlinked directory":         link(base, root+"/1/dir") + "/outside.png",
		"directory":                   root + "/1",
		"missing":                     root + "/1/none.png",
		"empty file":                  write(root+"/1/empty.png", ""),
		"symlink to database from id": link("../db/user.png", root+"/1/db.png"),
	} {
		if rec := get(path); rec.Code != http.StatusNotFound {
			t.Errorf("%s (%s): got %d %q", name, path, rec.Code, rec.Body.String())
		}
	}
}

func TestRefreshTokenIsNotAnAccessToken(t *testing.T) {
	v2, access := newTestRouter(t)
	v1 := InitRouter()
	privateKey, _ := service.MyService.User().GetKeyPair()
	refresh, err := jwt.GetRefreshToken("test", privateKey, 1)
	if err != nil {
		t.Fatal(err)
	}

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"v1 header": send(v1, http.MethodGet, "/v1/users/current", refresh, nil, "", ""),
		"v1 query":  send(v1, http.MethodGet, "/v1/users/current?token="+refresh, "", nil, "", ""),
		"v2":        send(v2, http.MethodGet, V2APIPath+"/events", refresh, nil, "192.168.1.50:1", ""),
	} {
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s with refresh token: got %d", name, rec.Code)
		}
	}
	if rec := send(v1, http.MethodGet, "/v1/users/current?token="+access, "", nil, "", ""); rec.Code != http.StatusOK {
		t.Errorf("access token in query: %d", rec.Code)
	}
	if rec := send(v1, http.MethodPost, "/v1/users/refresh", "", map[string]string{"refresh_token": access}, "", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("refresh with access token: %d", rec.Code)
	}
	if rec := send(v1, http.MethodPost, "/v1/users/refresh", "", map[string]string{"refresh_token": refresh}, "", ""); rec.Code != http.StatusOK {
		t.Errorf("refresh with refresh token: %d", rec.Code)
	}
}

// A client cannot choose the user id the handlers see.
func TestUserIDHeaderComesFromToken(t *testing.T) {
	_, access := newTestRouter(t)
	service.MyService.User().CreateUser(model2.UserDBModel{Username: "admin", Role: "admin"})
	req := httptest.NewRequest(http.MethodGet, "/v1/users/current", nil)
	req.Header.Set("Authorization", access)
	req.Header.Set("user_id", "99")
	rec := httptest.NewRecorder()
	InitRouter().ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `"admin"`) {
		t.Fatalf("spoofed user_id used: %s", rec.Body.String())
	}
}

func TestLoginLimitIsPerClient(t *testing.T) {
	newTestRouter(t)
	router := InitRouter()
	hash, err := encryption.HashPassword("password123")
	if err != nil {
		t.Fatal(err)
	}
	service.MyService.User().CreateUser(model2.UserDBModel{Username: "admin", Password: hash, Role: "admin"})

	// through the gateway: loopback peer, client address appended to X-Forwarded-For
	login := func(pwd, xff string) int {
		return send(router, http.MethodPost, "/v1/users/login", "", map[string]string{"username": "admin", "password": pwd}, "127.0.0.1:5000", xff).Code
	}

	for i := 0; i < 20; i++ {
		if code := login("", "10.0.0.1"); code == http.StatusTooManyRequests {
			t.Fatalf("empty request %d consumed the limit", i)
		}
	}
	for i := 0; i < 5; i++ {
		if code := login("wrong", "10.0.0.1"); code == http.StatusTooManyRequests {
			t.Fatalf("attempt %d limited", i)
		}
	}
	if code := login("password123", "10.0.0.1"); code != http.StatusTooManyRequests {
		t.Fatalf("sixth attempt: %d", code)
	}
	if code := login("password123", "1.2.3.4, 10.0.0.1"); code != http.StatusTooManyRequests {
		t.Fatalf("spoofed X-Forwarded-For got a new bucket: %d", code)
	}
	direct := send(router, http.MethodPost, "/v1/users/login", "", map[string]string{"username": "admin", "password": "wrong"}, "10.0.0.9:1", "10.0.0.1")
	if direct.Code == http.StatusTooManyRequests {
		t.Fatal("X-Forwarded-For trusted from a non-loopback peer")
	}
	if code := login("password123", "10.0.0.2"); code != http.StatusOK {
		t.Fatalf("other client locked out: %d", code)
	}

	// success clears that client's count
	for round := 0; round < 2; round++ {
		for i := 0; i < 4; i++ {
			login("wrong", "10.0.0.3")
		}
		if code := login("password123", "10.0.0.3"); code != http.StatusOK {
			t.Fatalf("round %d: %d", round, code)
		}
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if login("wrong", fmt.Sprintf("10.0.1.%d", i%2)) != http.StatusTooManyRequests {
				mu.Lock()
				allowed++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if allowed != 10 {
		t.Fatalf("concurrent attempts allowed: %d, want 5 for each of 2 clients", allowed)
	}
}

func TestOnlyOneAccountCanBeRegistered(t *testing.T) {
	newTestRouter(t)
	router := InitRouter()
	config.AppInfo.UserDataPath = t.TempDir()

	// keys handed out before any account exists
	keys := make([]string, 8)
	var wg sync.WaitGroup
	for i := range keys {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var res struct{ Data struct{ Key string } }
			_ = json.Unmarshal(send(router, http.MethodGet, "/v1/users/status", "", nil, "", "").Body.Bytes(), &res)
			keys[i] = res.Data.Key
		}(i)
	}
	wg.Wait()

	register := func(i int) int {
		return send(router, http.MethodPost, "/v1/users/register", "", map[string]string{"username": fmt.Sprint("admin", i), "password": "password123", "key": keys[i]}, "", "").Code
	}
	for i := 0; i < len(keys)-1; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			register(i)
		}(i)
	}
	wg.Wait()
	if n := service.MyService.User().GetUserCount(); n != 1 {
		t.Fatalf("users after concurrent registration: %d", n)
	}
	if code := register(len(keys) - 1); code == http.StatusOK {
		t.Fatal("unused key registered a second admin")
	}
}

func TestEventListenerSurvivesLargeAndBadMessages(t *testing.T) {
	newTestRouter(t)
	large := strings.Repeat("x", 100_000)

	bus := httptest.NewServer(websocket.Handler(func(ws *websocket.Conn) {
		for _, msg := range []string{
			`{"name":"no-uuid","sourceID":"local-storage","properties":{}}`,
			`{"name":"big","sourceID":"local-storage","uuid":"u1","properties":{"v":"` + large + `"}}`,
			`not json`,
		} {
			_ = websocket.Message.Send(ws, msg)
		}
	}))
	defer bus.Close()

	config.CommonInfo.RuntimePath = t.TempDir()
	if err := os.WriteFile(filepath.Join(config.CommonInfo.RuntimePath, external.MessageBusAddressFilename), []byte(bus.URL), 0o600); err != nil {
		t.Fatal(err)
	}

	// returns on a broken stream (and on close) so that EventListen reconnects
	for i := 0; i < 2; i++ {
		if err := listenEvents(); err == nil {
			t.Fatal("no error")
		}
		events := service.MyService.Event().GetEvents()
		if len(events) != 1 || events[0].UUID != "u1" || !strings.Contains(events[0].Properties, large) {
			t.Fatalf("stored %d events", len(events))
		}
	}
}
