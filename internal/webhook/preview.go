package webhook

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"text/template"
	"text/template/parse"
	"time"

	"github.com/gowthamgts/mailrelay/internal/models"
)

const (
	maxPreviewTemplate = 32 << 10
	maxPreviewJoin     = 1 << 20
	previewTimeout     = 2 * time.Second
)

// SampleEmail returns a made-up email with every field set, to preview payloads
// with. Its bodies contain quotes and line breaks, which templates must escape.
func SampleEmail() *models.ParsedEmail {
	return &models.ParsedEmail{
		From:     "sender@example.com",
		To:       []string{"alerts@example.org", "team@example.org"},
		CC:       []string{"cc@example.org"},
		Subject:  "Sample email",
		TextBody: "Hello,\n\nThis is a \"sample\" email from mailrelay.\n",
		HTMLBody: "<p>Hello,</p>\n<p class=\"note\">This is a <b>sample</b> email from mailrelay.</p>\n",
		Headers: mail.Header{
			"From":       {"sender@example.com"},
			"To":         {"alerts@example.org, team@example.org"},
			"Cc":         {"cc@example.org"},
			"Subject":    {"Sample email"},
			"Message-Id": {"<sample@example.com>"},
		},
		Attachments: []models.Attachment{{
			Filename:    "sample.txt",
			ContentType: "text/plain",
			Content:     base64.StdEncoding.EncodeToString([]byte("Sample attachment")),
		}},
		AuthResult: &models.AuthResult{
			TLS: true, SPF: models.AuthPass, DKIM: models.AuthPass, DMARC: models.AuthPass, ARC: models.AuthNone,
		},
		EnvelopeFrom: "sender@example.com",
		EnvelopeTo:   []string{"alerts@example.org"},
	}
}

// previewFuncs are the functions a previewed template may call. Others, such as
// printf, can build huge values in memory without writing any output.
var previewFuncs = []string{
	"first", "last", "join", "default",
	"and", "or", "not", "eq", "ne", "lt", "le", "gt", "ge", "len", "index", "slice",
}

// RenderPreview renders a template that nobody has vouched for, and returns at
// most limit bytes of the result and whether that cut it short. A template can't
// be interrupted while it runs, so those that could run or grow without bound
// are refused up front: without loops and calls, the work is limited by the
// length of the template.
func RenderPreview(ctx context.Context, email *models.ParsedEmail, text string, limit int) ([]byte, bool, error) {
	if len(text) > maxPreviewTemplate {
		return nil, false, fmt.Errorf("templates over %d KB can't be previewed", maxPreviewTemplate>>10)
	}
	tmpl, err := ParseTemplate(text)
	if err != nil {
		return nil, false, fmt.Errorf("parsing template: %w", err)
	}
	if tmpl.Tree != nil {
		if err := checkPreview(tmpl.Root); err != nil {
			return nil, false, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, previewTimeout)
	defer cancel()
	tmpl.Funcs(template.FuncMap{
		"first": func(v rawJSON) (rawJSON, error) { return jsonFirst(v), ctx.Err() },
		"last":  func(v rawJSON) (rawJSON, error) { return jsonLast(v), ctx.Err() },
		"join": func(sep string, v rawJSON) (rawJSON, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if len(sep)*bytes.Count(v, []byte(",")) > maxPreviewJoin {
				return nil, errors.New("join would produce too much text to preview")
			}
			return jsonJoin(sep, v)
		},
		"default": func(def any, v rawJSON) (rawJSON, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return jsonDefault(def, v)
		},
	})
	data, err := emailTemplateData(email)
	if err != nil {
		return nil, false, fmt.Errorf("preparing template data: %w", err)
	}
	out := &limitedBuffer{limit: limit}
	if err := tmpl.Execute(out, data); err != nil && !errors.Is(err, errPreviewFull) {
		return nil, false, fmt.Errorf("executing template: %w", err)
	}
	return out.buf.Bytes(), out.full, nil
}

func checkPreview(node parse.Node) error {
	refuse := func(what string) error {
		return fmt.Errorf("templates that use %s can't be previewed", what)
	}
	all := func(nodes ...parse.Node) error {
		for _, n := range nodes {
			if err := checkPreview(n); err != nil {
				return err
			}
		}
		return nil
	}
	branch := func(b parse.BranchNode) error {
		if err := all(b.Pipe, b.List); err != nil || b.ElseList == nil {
			return err
		}
		return checkPreview(b.ElseList)
	}
	// Methods copy the value, and variables could hold on to many copies.
	fields := func(names []string) error {
		if slices.Contains(names, "String") {
			return refuse("methods")
		}
		return nil
	}
	switch n := node.(type) {
	case *parse.ListNode:
		return all(n.Nodes...)
	case *parse.ActionNode:
		return checkPreview(n.Pipe)
	case *parse.IfNode:
		return branch(n.BranchNode)
	case *parse.WithNode:
		return branch(n.BranchNode)
	case *parse.PipeNode:
		for _, cmd := range n.Cmds {
			if err := all(cmd.Args...); err != nil {
				return err
			}
		}
		return nil
	case *parse.IdentifierNode:
		if !slices.Contains(previewFuncs, n.Ident) {
			return refuse(n.Ident)
		}
		return nil
	case *parse.FieldNode:
		return fields(n.Ident)
	case *parse.VariableNode:
		return fields(n.Ident)
	case *parse.ChainNode:
		if err := fields(n.Field); err != nil {
			return err
		}
		return checkPreview(n.Node)
	case *parse.TextNode, *parse.CommentNode, *parse.DotNode, *parse.NilNode,
		*parse.BoolNode, *parse.NumberNode, *parse.StringNode:
		return nil
	case *parse.RangeNode:
		return refuse("range")
	case *parse.TemplateNode:
		return refuse("nested templates")
	}
	return refuse(node.String())
}

var errPreviewFull = errors.New("preview limit reached")

// limitedBuffer keeps the first limit bytes and then fails, which stops the
// template.
type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
	full  bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.limit - b.buf.Len(); len(p) > room {
		b.buf.Write(p[:room])
		b.full = true
		return room, errPreviewFull
	}
	return b.buf.Write(p)
}
