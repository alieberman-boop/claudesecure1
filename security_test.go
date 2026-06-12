package main

import (
	"golang.org/x/crypto/bcrypt"
	"net/http"
	"os/exec"
	"regexp"
)

var validDomain = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9\-\.]{0,251}[a-zA-Z0-9]$`)

func commandHandler(w http.ResponseWriter, r *http.Request) {
	userInputHost := r.URL.Query().Get("domain")
	
	if !validDomain.MatchString(userInputHost) {
		http.Error(w, "Invalid domain", http.StatusBadRequest)
		return
	}

	cmd := exec.Command("nslookup", userInputHost)
	output, err := cmd.CombinedOutput()
	if err != nil {
		w.Write([]byte("Execution failed"))
		return
	}
	w.Write(output)
}

func HashPassword(rawPassword string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(rawPassword), bcrypt.DefaultCost)
	return string(hash), err
}

func VerifyUserPassword(rawPassword string, storedHash string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(rawPassword))
	return err == nil
}

func main() {
	http.HandleFunc("/lookup", commandHandler)
	http.ListenAndServe(":9000", nil)
}
