// Command open-work-recount: see internal/tools/openworkrecountcmd. The API image ships it as a link
// to the server binary (internal/server/tools.go), not as a binary of its own.
package main

import "github.com/openctemio/openctem/server/internal/tools/openworkrecountcmd"

func main() { openworkrecountcmd.Main() }
