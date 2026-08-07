// Command vulnatray shows VulnaAgent's status in the Windows notification area.
//
// It runs in the logged-in user's session because a LocalSystem service cannot
// draw a tray icon, and it only ever reads the status file the agent publishes.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/codebooker/vulna/scout/internal/hostagent"
	"github.com/codebooker/vulna/scout/internal/traymenu"
)

func main() {
	stateDir := flag.String("state-dir", "", "agent state directory")
	flag.Parse()

	dir := *stateDir
	if dir == "" {
		dir = hostagent.DefaultStateDir()
	}
	if err := traymenu.Run(dir); err != nil {
		fmt.Fprintf(os.Stderr, "vulnatray: %v\n", err)
		os.Exit(1)
	}
}
