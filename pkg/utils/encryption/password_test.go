package encryption

import (
	"strings"
	"testing"
)

func TestPassword(t *testing.T) {
	hash, err := HashPassword("password123")
	if err != nil || !strings.HasPrefix(hash, "$2") {
		t.Fatalf("not bcrypt: %q %v", hash, err)
	}
	if ok, legacy := CheckPassword(hash, "password123"); !ok || legacy {
		t.Fatalf("bcrypt: ok=%v legacy=%v", ok, legacy)
	}
	if ok, _ := CheckPassword(hash, "password124"); ok {
		t.Fatal("wrong password accepted")
	}

	const md5 = "482c811da5d5b4bc6d497ffa98491e38" // MD5("password123")
	if ok, legacy := CheckPassword(md5, "password123"); !ok || !legacy {
		t.Fatalf("md5: ok=%v legacy=%v", ok, legacy)
	}
	if ok, _ := CheckPassword(md5, "password124"); ok {
		t.Fatal("wrong password accepted against md5")
	}
	if ok, _ := CheckPassword(md5, md5); ok {
		t.Fatal("the hash itself accepted as password")
	}
	if ok, _ := CheckPassword("", ""); ok {
		t.Fatal("empty stored hash accepted")
	}
}

// bcrypt alone ignores everything after 72 bytes.
func TestPasswordLong(t *testing.T) {
	long := strings.Repeat("a", 100)
	hash, err := HashPassword(long)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := CheckPassword(hash, long); !ok {
		t.Fatal("long password rejected")
	}
	if ok, _ := CheckPassword(hash, long[:72]); ok {
		t.Fatal("password truncated")
	}
}
