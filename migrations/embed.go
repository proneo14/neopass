// Package migrations embeds the SQLite schema so the server also works where this
// folder is not shipped, such as inside the desktop app.
package migrations

import "embed"

// SQLite holds the files in the sqlite folder.
//
//go:embed sqlite/*.sql
var SQLite embed.FS
