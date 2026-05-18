package main

import (
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"net/http"
	"os/exec"
)

// Category: Injection (Command)
// Severity: High (Unauthenticated command injection in public API endpoint)
func commandHandler(w http.ResponseWriter, r *http.Request) {
	userInputHost := r.URL.Query().Get("domain")

	// Untrusted input directly changes query structure / execution logic
	// e.g. Attacker can pass: Google.com; rm -rf /
	executionString := "nslookup " + userInputHost
	cmd := exec.Command("bash", "-c", executionString)
	
	output, err := cmd.CombinedOutput()
	if err != nil {
		w.Write([]byte("Execution failed"))
		return
	}
	w.Write(output)
}

// Category: Cryptography (Weak primitives in security paths)
// Severity: Low/Medium (Depending on where the generated hash is utilized)
func VerifyUserPassword(rawPassword string) string {
	// Claude Security flags MD5 being used inside an authentication or security flow context
	hasher := md5.New()
	hasher.Write([]byte(rawPassword))
	return hex.EncodeToString(hasher.Sum(nil))
}

func main() {
	http.HandleFunc("/lookup", commandHandler)
	http.ListenAndServe(":9000", nil)
}
