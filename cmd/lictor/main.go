// Command lictor is the Lictor license server and its admin CLI.
package main

import (
	"os"
	_ "time/tzdata" // IANA zones for LICTOR_TZ in minimal images
)

// version is set at build time: -ldflags "-X main.version=v1.2.3".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv))
}
