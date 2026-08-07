// Command vulnaagent is the self-scoped VulnaAgent host inventory endpoint.
package main

import (
	"os"

	"github.com/codebooker/vulna/scout/internal/hostagent"
)

func main() {
	os.Exit(hostagent.Execute(os.Args[1:], os.Stdout, os.Stderr))
}
