package route

import (
	"os"

	"github.com/IceWhaleTech/CasaOS-Common/middleware"
	v1 "github.com/IceWhaleTech/CasaOS-UserService/route/v1"
	"github.com/gin-contrib/gzip"
	"github.com/gin-gonic/gin"
)

func InitRouter() *gin.Engine {
	r := gin.New()
	// The gateway proxies from loopback and appends the client to X-Forwarded-For; ClientIP (login limit) trusts nothing else.
	_ = r.SetTrustedProxies([]string{"127.0.0.1", "::1"}) // cannot fail: constant, valid addresses
	r.Use(ginLogger(logOutput), gin.Recovery())
	r.Use(middleware.Cors())
	// r.Use(middleware.WriteLog())
	r.Use(gzip.Gzip(gzip.DefaultCompression))

	// check if environment variable is set
	if ginMode, success := os.LookupEnv("GIN_MODE"); success {
		gin.SetMode(ginMode)
	} else {
		gin.SetMode(gin.ReleaseMode)
	}

	r.POST("/v1/users/register", v1.PostUserRegister)
	r.POST("/v1/users/login", v1.PostUserLogin)
	r.POST("/v1/users/refresh", v1.PostUserRefreshToken)
	// No short-term modifications
	r.GET("/v1/users/image", v1.GetUserImage)

	r.GET("/v1/users/status", v1.GetUserStatus) // init/check

	v1Group := r.Group("/v1")

	v1Group.Use(requireAccessToken)
	{
		v1UsersGroup := v1Group.Group("/users")
		v1UsersGroup.Use()
		{
			v1UsersGroup.GET("/current", v1.GetUserInfo)
			v1UsersGroup.PUT("/current", v1.PutUserInfo)
			v1UsersGroup.PUT("/current/password", v1.PutUserPassword)

			v1UsersGroup.GET("/current/custom/:key", v1.GetUserCustomConf)
			v1UsersGroup.POST("/current/custom/:key", v1.PostUserCustomConf)

			v1UsersGroup.PUT("/current/image/:key", v1.PutUserImage)

			v1UsersGroup.PUT("/avatar", v1.PutUserAvatar)
			v1UsersGroup.GET("/avatar", v1.GetUserAvatar)
		}
	}

	return r
}
