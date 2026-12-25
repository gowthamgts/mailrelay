package webhook

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gowthamgts/mailrelay/internal/models"
)

func TestRenderPreview(t *testing.T) {
	email := &models.ParsedEmail{Subject: "Hi", TextBody: strings.Repeat("b", 5000), To: []string{"a@example.com", "b@example.com"}}
	for text, want := range map[string]string{
		`{"s": {{ .Subject }}, "to": {{ .To | join ", " }}}`:                             `{"s": "Hi", "to": "a@example.com, b@example.com"}`,
		`{{ if eq (len .To) 9 }}x{{ else }}{{ .To | first }}{{ end }}`:                   `"a@example.com"`,
		`{{ with $x := .CC | default "none" }}{{ $x }}{{ end }}{{ last $.To }}`:          `"none""b@example.com"`,
		`{{/* note */}}{{ if and true (not nil) }}{{ index (slice "ab" 1) 0 }}{{ end }}`: `98`,
	} {
		got, cut, err := RenderPreview(context.Background(), email, text, 1000)
		if err != nil || cut || string(got) != want {
			t.Errorf("%s = %s, %v, %v", text, got, cut, err)
		}
	}
	if got, cut, err := RenderPreview(context.Background(), email, `{{ .TextBody }}{{ .TextBody }}`, 100); err != nil || !cut || len(got) != 100 {
		t.Errorf("long output = %d bytes, %v, %v", len(got), cut, err)
	}
}

func TestSampleEmailFillsEveryVariable(t *testing.T) {
	data, err := emailTemplateData(SampleEmail())
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range data {
		if s := value.String(); s == "null" || s == `""` || s == "[]" || s == "{}" {
			t.Errorf("%s is empty", name)
		}
	}
}

func TestRenderPreviewRefusals(t *testing.T) {
	email := &models.ParsedEmail{Subject: "Hi", To: strings.Split(strings.Repeat("a@example.com ", 100), " ")}
	bomb := `{{define "t0"}}{{end}}`
	for i := 1; i <= 60; i++ {
		bomb += fmt.Sprintf(`{{define "t%d"}}{{template "t%d"}}{{template "t%d"}}{{end}}`, i, i-1, i-1)
	}
	doubling := `{{$x := "x"}}` + strings.Repeat(`{{$x = printf "%s%s" $x $x}}`, 60)
	start := time.Now()
	for text, want := range map[string]string{
		bomb + `{{template "t60"}}`:                           "nested templates",
		doubling:                                              "printf",
		`{{range 1000000000000}}{{end}}`:                      "range",
		`{{if .Subject}}{{else}}{{print 1}}{{end}}`:           "print",
		`{{with .Subject}}{{html .}}{{end}}`:                  "html",
		`{{$x := .Subject.String}}`:                           "methods",
		`{{$x := .Subject}}{{$x.String}}`:                     "methods",
		`{{(first .To).String}}`:                              "methods",
		`{{(html .Subject).Foo}}`:                             "html",
		`{{if (printf "x")}}{{end}}`:                          "printf",
		`{{.To | join "` + strings.Repeat("x", 30000) + `"}}`: "too much text",
		strings.Repeat("x", maxPreviewTemplate+1):             "can't be previewed",
		`{{.Subject`:                                          "parsing template",
		`{{index .To 99999}}`:                                 "executing template",
	} {
		if _, _, err := RenderPreview(context.Background(), email, text, 1000); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.60s: %v", text, err)
		}
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("took %v", took)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, text := range []string{`{{first .To}}`, `{{last .To}}`, `{{join "," .To}}`, `{{default "x" .To}}`} {
		if _, _, err := RenderPreview(ctx, email, text, 1000); err == nil {
			t.Errorf("%s ran after the deadline", text)
		}
	}
}
