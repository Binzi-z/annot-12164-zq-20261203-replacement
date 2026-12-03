// Command auditor is the offline Go auditor for fictional component
// inventories. It has no network behavior and no real vulnerability data.
//
// See internal/cli for the command surface and `go run . help` for usage.
package main

import (
	"os"

	"example.com/feedback/task-12164/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
