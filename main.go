// Command auditor (root entry) is the same offline auditor as
// ./cmd/auditor. Having a root main package lets `go run .` and
// `go build .` work from the module root.
package main

import (
	"os"

	"example.com/feedback/task-12164/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
