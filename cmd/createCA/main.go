package main

import (
	"fmt"
	"log"
	"os"
	"time"

	"github.com/je4/trustutil/v3/pkg/certutil"
)

func main() {
	pwd := os.Getenv("CA_KEY_PASS")
	if pwd == "" {
		log.Panicf("CA_KEY_PASS not set")
	}

	ca, caPrivKey, err := certutil.CreateCAWithRequest(certutil.CARequest{
		Subject:  certutil.DefaultSubject("Dummy CA"),
		KeyType:  certutil.DefaultKeyType,
		Duration: time.Hour * 24 * 365 * 10,
	})
	if err != nil {
		panic(err)
	}
	encCAPrivKey, err := certutil.EncryptPrivateKey(caPrivKey, []byte(pwd))
	if err != nil {
		log.Panicf("cannot encrypt private key: %v", err)
	}
	if err := os.WriteFile("ca.crt", ca, 0644); err != nil {
		log.Panicf("cannot write ca.crt: %v", err)
	}
	if err := os.WriteFile("ca.key", encCAPrivKey, 0644); err != nil {
		log.Panicf("cannot write ca.key: %v", err)
	}
	for i := range 3 {
		ca, key, err := certutil.CreateCAWithRequest(certutil.CARequest{
			Subject:  certutil.DefaultSubject(fmt.Sprintf("Dummy CA #%d", i)),
			KeyType:  certutil.DefaultKeyType,
			Duration: time.Hour * 24 * 365 * 10,
		})
		if err != nil {
			panic(err)
		}
		println(string(ca))
		println(string(key))
		println("-----")
	}
}
