package web

import (
	"regexp"
	"testing"
)

// A function in the page scripts named like a browser global hides it for
// the whole script: a local history() once broke navigation because
// history.pushState stopped existing. Keep such names out.
func TestScriptsDoNotShadowBrowserGlobals(t *testing.T) {
	globals := map[string]bool{}
	for _, g := range []string{"alert", "blur", "caches", "close", "closed", "confirm", "crypto", "document",
		"event", "external", "fetch", "find", "focus", "frames", "history", "indexedDB", "length", "localStorage",
		"location", "matchMedia", "name", "navigator", "open", "opener", "origin", "parent", "performance",
		"postMessage", "print", "prompt", "screen", "scroll", "self", "sessionStorage", "status", "stop", "top",
		"window"} {
		globals[g] = true
	}
	// Top-level names of the script's closure (two-space indent). Names
	// inside a function only shadow within it, which is harmless.
	decl := regexp.MustCompile(`(?m)^  (?:async\s+)?function\s+(\w+)\s*\(|^  (?:const|let|var)\s+(\w+)\s*=`)
	for _, name := range []string{"app.js", "settings.js"} {
		src, err := FS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range decl.FindAllStringSubmatch(string(src), -1) {
			id := m[1] + m[2]
			if globals[id] {
				t.Errorf("%s declares %q, which hides the browser's own", name, id)
			}
		}
	}
}

// A RegExp lookbehind does not parse on Safari before 16.4: the whole
// expression throws, and once that left the headline blank. Keep them out.
func TestScriptsAvoidLookbehind(t *testing.T) {
	lookbehind := regexp.MustCompile(`\(\?<[!=]`)
	for _, name := range []string{"app.js", "settings.js"} {
		src, err := FS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if loc := lookbehind.FindIndex(src); loc != nil {
			t.Errorf("%s uses a RegExp lookbehind at byte %d", name, loc[0])
		}
	}
}
