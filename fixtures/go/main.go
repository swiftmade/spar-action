// Deliberately vulnerable samples for spar-action's own tests. Each line marked "expect:" must be found.
package main

import (
	"crypto/tls"
	"database/sql"
	"fmt"
	"os/exec"
)

func handler(db *sql.DB, userInput string) {
	_ = &tls.Config{InsecureSkipVerify: true} // expect: spar.go.tls-insecure-skip-verify
	db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", userInput)) // expect: spar.go.sql-string-building
	db.Query("SELECT * FROM users WHERE id = ?", userInput) // fine
	exec.Command("sh", "-c", "ls "+userInput) // expect: spar.go.shell-command-from-variable
	exec.Command("sh", "-c", "ls -la") // fine
}

func main() {}
