// Package web holds the page served by `transmog serve`: one HTML file, one
// stylesheet, one script and the tab icon, embedded in the binary.
package web

import "embed"

// FS contains index.html, app.css, app.js, icon.svg and settings.js (the
// Settings view, loaded only when opened).
//
//go:embed index.html app.css app.js icon.svg settings.js
var FS embed.FS
