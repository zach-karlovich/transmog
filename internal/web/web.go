// Package web holds the page served by `transmog serve`: one HTML file, one
// stylesheet and one script, embedded in the binary.
package web

import "embed"

// FS contains index.html, app.css and app.js.
//
//go:embed index.html app.css app.js
var FS embed.FS
