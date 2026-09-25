// Package web holds the page served by `transmog serve`: one HTML file, one
// stylesheet, one script and the tab icon, embedded in the binary.
package web

import "embed"

// FS contains index.html, app.css, app.js, icon.svg, settings.js (the
// Settings view, loaded only when opened) and the home-screen icons.
//
//go:embed index.html app.css app.js icon.svg settings.js icon-180.png icon-512.png
var FS embed.FS
