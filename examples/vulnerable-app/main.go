package main

import (
	"crypto/des"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"fmt"
)

func main() {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	block, _ := des.NewCipher([]byte("12345678"))
	sum := sha1.Sum([]byte("hello"))
	fmt.Println(key, block, sum)
}
