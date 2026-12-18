package web

import (
	"bytes"
	_ "embed"
)

//go:embed ui.html
var html []byte

//go:embed app.js
var js []byte

//go:embed parse.js
var parser []byte

//go:embed style.css
var css []byte

const CSP = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; font-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"

func Page(panelSession bool) []byte {
	page := html
	if panelSession {
		page = bytes.Replace(page, []byte("<body>"), []byte("<body data-panel-session>"), 1)
	}
	page = bytes.Replace(page, []byte("/*CSS*/"), css, 1)
	page = bytes.Replace(page, []byte("/*PARSE*/"), parser, 1)
	return bytes.Replace(page, []byte("/*JS*/"), js, 1)
}
