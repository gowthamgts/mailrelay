package webui

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// A missing icon would otherwise only show up as a page that stops halfway.
func TestTemplateIconsExist(t *testing.T) {
	files, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	used := 0
	for _, file := range files {
		body, err := templateFS.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`\{\{icon "([^"]*)" "([^"]*)"\}\}`).FindAllStringSubmatch(string(body), -1) {
			used++
			svg, err := icon(m[1], m[2])
			if err != nil {
				t.Errorf("%s: %v", file, err)
			} else if !strings.HasPrefix(string(svg), `<svg class="`) || !strings.HasSuffix(string(svg), "</svg>") || strings.Count(string(svg), "<svg") != 1 {
				t.Errorf("%s: %s = %s", file, m[1], svg)
			}
		}
	}
	if used == 0 {
		t.Error("no icons found in the templates")
	}

	if _, err := icon("missing", ""); err == nil {
		t.Error("no error for a missing icon")
	}
	if _, err := inlineIcon("other", `<svg viewBox="0 0 24 24"><path d="M0 0"/></svg>`, ""); err == nil {
		t.Error("no error for an icon in another format")
	}
}
