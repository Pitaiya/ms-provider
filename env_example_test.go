package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The vault check compares the vault with .env.example, so a variable the code
// reads and the file does not name would be missing where the service runs.
func TestEveryVariableReadIsInTheExample(t *testing.T) {
	code, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	example, err := os.ReadFile(".env.example")
	if err != nil {
		t.Fatal(err)
	}
	read := regexp.MustCompile(`(?:env|os\.Getenv)\("([A-Z][A-Z0-9_]*)"\)`).FindAllSubmatch(code, -1)
	if len(read) == 0 {
		t.Fatal("no variable found in main.go")
	}
	named := "\n" + strings.ReplaceAll(string(example), "\r", "")
	for _, match := range read {
		if name := string(match[1]); !strings.Contains(named, "\n"+name+"=") {
			t.Errorf("%s is read by the code and missing from .env.example", name)
		}
	}
}
