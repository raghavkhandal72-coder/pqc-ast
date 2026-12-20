package fixture

import (
	"crypto/sha256"
	"crypto/sha512"
)

func modern() {
	_ = sha256.New()
	_ = sha512.New()
	algorithm := "ML-KEM-768"
	_ = algorithm
}
