package route

import (
	"crypto/ecdsa"
	"errors"
	"net/http"
	"strconv"

	"github.com/IceWhaleTech/CasaOS-Common/model"
	"github.com/IceWhaleTech/CasaOS-Common/utils/common_err"
	"github.com/IceWhaleTech/CasaOS-Common/utils/jwt"
	"github.com/IceWhaleTech/CasaOS-UserService/service"
	"github.com/gin-gonic/gin"
)

// accessClaims accepts access tokens only. CasaOS-Common issues them as "casaos" and refresh tokens as "refresh",
// with the same key, and its own Validate does not look at the issuer.
func accessClaims(token string) (*jwt.Claims, error) {
	claims, err := jwt.ParseToken(token, func() (*ecdsa.PublicKey, error) {
		_, publicKey := service.MyService.User().GetKeyPair()
		return publicKey, nil
	})
	if err != nil {
		return nil, err
	}
	if !claims.VerifyIssuer("casaos", true) {
		return nil, errors.New("not an access token")
	}
	return claims, nil
}

// requireAccessToken is CasaOS-Common's jwt.JWT plus the issuer check.
func requireAccessToken(c *gin.Context) {
	token := c.GetHeader("Authorization")
	if len(token) == 0 {
		token = c.Query("token")
	}

	claims, err := accessClaims(token)
	if err != nil {
		c.AbortWithStatusJSON(http.StatusUnauthorized, model.Result{Success: common_err.ERROR_AUTH_TOKEN, Message: "token is invalid"})
		return
	}

	c.Request.Header.Set("user_id", strconv.Itoa(claims.ID)) // Set, not Add: a client's own user_id header must not win
}
