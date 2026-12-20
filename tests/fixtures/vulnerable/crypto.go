package fixture

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha1"
)

func legacy() {
	_ = rsa.GenerateKey
	_ = ecdsa.GenerateKey
	_ = dsa.GenerateKey
	_ = sha1.New()
	_ = md5.New()
}
