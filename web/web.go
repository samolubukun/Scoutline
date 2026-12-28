// Package web embeds Scoutline's built React web interface.
package web

import "embed"

// Dist holds the compiled static frontend bundle from ui/.
//
//go:embed all:dist
var Dist embed.FS
