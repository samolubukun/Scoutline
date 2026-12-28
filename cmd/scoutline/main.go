// Command scoutline is the entry point for the Scoutline scanner and web server.
package main

import (
	"os"

	"scoutline/internal/cli"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(cli.Execute(version))
}
