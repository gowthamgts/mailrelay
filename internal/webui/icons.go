package webui

import (
	"embed"
	"fmt"
	"html/template"
	"strings"
)

// iconFS holds the icons that templates use, unmodified from
// https://lucide.dev/icons. To use another one, add its SVG file.
//
//go:embed icons
var iconFS embed.FS

// icon returns the Lucide icon called name as inline SVG, sized and colored by
// the CSS classes. It's hidden from screen readers, so a button with only an icon
// needs an aria-label.
func icon(name, classes string) (template.HTML, error) {
	file, err := iconFS.ReadFile("icons/" + name + ".svg")
	if err != nil {
		return "", fmt.Errorf("unknown icon %q", name)
	}
	return inlineIcon(name, string(file), classes)
}

// inlineIcon replaces the opening tag of a Lucide SVG file with a shorter one that
// has the CSS classes.
func inlineIcon(name, file, classes string) (template.HTML, error) {
	_, svg, found := strings.Cut(file, "\n>")
	if !found {
		return "", fmt.Errorf("icon %q isn't in the Lucide format", name)
	}
	shapes := strings.Join(strings.Fields(svg), " ")
	return template.HTML(`<svg class="` + template.HTMLEscapeString(classes) +
		`" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">` + shapes), nil
}
