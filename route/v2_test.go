package route

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/IceWhaleTech/CasaOS-Common/utils/jwt"
	"github.com/IceWhaleTech/CasaOS-UserService/model"
	"github.com/IceWhaleTech/CasaOS-UserService/service"
	model2 "github.com/IceWhaleTech/CasaOS-UserService/service/model"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

type testRepo struct {
	service.Repository
	user  service.UserService
	event service.EventService
}

func (r testRepo) User() service.UserService   { return r.user }
func (r testRepo) Event() service.EventService { return r.event }

func newTestRouter(t *testing.T) (http.Handler, string) {
	t.Helper()

	db, err := gorm.Open(sqlite.Open(t.TempDir()+"/user.db"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(model2.UserDBModel{}, model.EventModel{}); err != nil {
		t.Fatal(err)
	}

	user := service.NewUserService(db)
	service.MyService = testRepo{user: user, event: service.NewEventService(db)}

	privateKey, _ := user.GetKeyPair()
	token, err := jwt.GetAccessToken("test", privateKey, 1)
	if err != nil {
		t.Fatal(err)
	}

	return InitV2Router(), token
}

// V2 skips JWT for loopback callers (local services). The gateway proxies LAN clients from 127.0.0.1 with their
// address in X-Forwarded-For, so that header, not the peer address, must decide.
func TestV2LoopbackSkipper(t *testing.T) {
	router, token := newTestRouter(t)

	tests := []struct {
		name       string
		remoteAddr string
		xff        string
		token      bool
		want       int
	}{
		{"gateway-proxied LAN client, no token", "127.0.0.1:5000", "192.168.1.50", false, http.StatusUnauthorized},
		{"gateway-proxied public client, no token", "127.0.0.1:5000", "8.8.8.8", false, http.StatusUnauthorized},
		{"client spoofs loopback behind gateway, no token", "127.0.0.1:5000", "192.168.1.50, 127.0.0.1", false, http.StatusUnauthorized},
		{"local service, XFF loopback", "127.0.0.1:5000", "127.0.0.1", false, http.StatusOK},
		{"local service, no XFF", "127.0.0.1:5000", "", false, http.StatusOK},
		{"local service IPv6", "[::1]:5000", "", false, http.StatusOK},
		{"remote peer spoofs XFF 127.0.0.1", "192.168.1.50:5000", "127.0.0.1", false, http.StatusUnauthorized},
		{"remote peer, no token", "192.168.1.50:5000", "", false, http.StatusUnauthorized},
		{"remote peer, tampered token", "192.168.1.50:5000", "", true, http.StatusUnauthorized},
		{"gateway-proxied LAN client, valid token", "127.0.0.1:5000", "192.168.1.50", true, http.StatusOK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, V2APIPath+"/events", nil)
			req.RemoteAddr = tt.remoteAddr
			if tt.xff != "" {
				req.Header.Set("X-Forwarded-For", tt.xff)
			}
			if tt.token {
				if tt.name == "remote peer, tampered token" {
					req.Header.Set("Authorization", token+"x")
				} else {
					req.Header.Set("Authorization", token)
				}
			}

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != tt.want {
				t.Fatalf("got %d, want %d (body %s)", rec.Code, tt.want, rec.Body.String())
			}
		})
	}
}

// V1 has no loopback exemption: protected routes need a token from every peer, however X-Forwarded-For looks.
func TestV1ProtectedRoutesNeedToken(t *testing.T) {
	_, token := newTestRouter(t)
	router := InitRouter()

	for _, peer := range []struct{ remote, xff string }{
		{"127.0.0.1:5000", ""},
		{"127.0.0.1:5000", "192.168.1.50"},
		{"192.168.1.50:5000", "127.0.0.1"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/v1/users/current", nil)
		req.RemoteAddr = peer.remote
		if peer.xff != "" {
			req.Header.Set("X-Forwarded-For", peer.xff)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%+v without token: got %d, want 401", peer, rec.Code)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/users/current", nil)
	req.Header.Set("Authorization", token)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code == http.StatusUnauthorized {
		t.Fatalf("valid token rejected: %s", rec.Body.String())
	}
}
