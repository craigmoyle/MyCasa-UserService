package encryption

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"

	"golang.org/x/crypto/bcrypt"
)

// bcrypt only reads 72 bytes, so it is given the 44 byte base64 SHA-256 of the password.
func prehash(password string) []byte {
	sum := sha256.Sum256([]byte(password))
	return []byte(base64.StdEncoding.EncodeToString(sum[:]))
}

func HashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword(prehash(password), bcrypt.DefaultCost)
	return string(hash), err
}

// CheckPassword reports whether password matches the stored hash. legacy means the stored hash is an old
// unsalted MD5, which the caller should replace.
func CheckPassword(stored, password string) (ok, legacy bool) {
	if bcrypt.CompareHashAndPassword([]byte(stored), prehash(password)) == nil {
		return true, false
	}
	legacy = subtle.ConstantTimeCompare([]byte(stored), []byte(GetMD5ByStr(password))) == 1
	return legacy, legacy
}
