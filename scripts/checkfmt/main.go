package main

import (
	"fmt"
	"os"
	"os/exec"
)

func main() {
	out, err := exec.Command("gofmt", "-l", "cmd", "internal", "scripts", "tests").CombinedOutput()
	if err != nil || len(out) > 0 {
		fmt.Fprintf(os.Stderr, "gofmt check failed (%v)\n%s", err, out)
		os.Exit(1)
	}
}
