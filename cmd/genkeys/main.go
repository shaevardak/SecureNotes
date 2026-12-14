// genkeys: .env үшін кездейсоқ құпия мәндерді жасайды.
package main

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"
)

func main() {
	jwt := make([]byte, 32)
	enc := make([]byte, 32)
	if _, err := rand.Read(jwt); err != nil {
		log.Fatal(err)
	}
	if _, err := rand.Read(enc); err != nil {
		log.Fatal(err)
	}
	fmt.Println("JWT_SECRET=" + base64.RawURLEncoding.EncodeToString(jwt))
	fmt.Println("ENC_KEY=" + base64.StdEncoding.EncodeToString(enc))
}
