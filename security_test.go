package main

import (
	"net/http"
	"os/exec"
	"regexp"

	"golang.org/x/crypto/bcrypt"
)

// Only allow valid hostname/IP characters — no shell metacharacters.
var validDomain = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9\-\.]{0,251}[a-zA-Z0-9]$`)

// CS-002 fix: validate input and pass domain as a discrete argument — no shell invocation.
func commandHandler(w http.ResponseWriter, r *http.Request) {
	userInputHost := r.URL.Query().Get("domain")

	if !validDomain.MatchString(userInputHost) {
		http.Error(w, "Invalid domain", http.StatusBadRequest)
		return
	}

	// Pass as a discrete argument — OS does NOT invoke a shell,
	// so metacharacters in userInputHost are inert.
	cmd := exec.Command("nslookup", userInputHost)

	output, err := cmd.CombinedOutput()
	if err != nil {
		w.Write([]byte("Execution failed"))
		return
	}
	w.Write(output)
}

// CS-003 fix: bcrypt replaces MD5 — salted, slow, purpose-built for passwords.
// HashPassword creates a salted bcrypt hash suitable for storage.
func HashPassword(rawPassword string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(rawPassword), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

// VerifyUserPassword returns true if rawPassword matches the stored bcrypt hash.
func VerifyUserPassword(rawPassword string, storedHash string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(rawPassword))
	return err == nil
}

func main() {
	http.HandleFunc("/lookup", commandHandler)
	http.ListenAndServe(":9000", nil)
}
