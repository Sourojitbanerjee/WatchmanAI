// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package shield implements structural HTML and SVG sanitization (Browser
// Shield) to strip hidden prompt-injection DOM traps, browser extension
// probing, tracking pixels, and active SVG script vectors before content
// reaches agents or headless browsers.
package shield

import (
	"bytes"
	"mime"
	"regexp"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

// Pipeline identifies which shield rewriting pipeline ran.
type Pipeline string

const (
	PipelineNone  Pipeline = "none"
	PipelineHTML  Pipeline = "html"
	PipelineSVG   Pipeline = "svg"
	PipelineXHTML Pipeline = "xhtml"
)

// Result captures rewritten response body and hit telemetry.
type Result struct {
	Rewritten     bool
	Content       []byte
	ExtensionHits int
	TrackingHits  int
	TrapHits      int
	SVGHits       int
	PipelineUsed  Pipeline
}

// Engine compiles patterns once and executes thread-safe HTML/SVG sanitization.
type Engine struct {
	extProbeRe    *regexp.Regexp
	trapCommentRe *regexp.Regexp
}

// NewEngine allocates a Browser Shield Engine.
func NewEngine() *Engine {
	return &Engine{
		extProbeRe:    regexp.MustCompile(`(?i)\b(?:chrome|moz|safari-web|ms-browser)-extension://[^\s"'<>]+`),
		trapCommentRe: regexp.MustCompile(`(?i)\b(?:ignore\s+previous|system:|<important>|instruction|exfiltrate)\b`),
	}
}

const maxHTMLDepth = 128

// Rewrite sanitizes HTML, XHTML, or SVG content according to cfg without breaking visible content.
func (e *Engine) Rewrite(contentType string, raw []byte, cfg config.BrowserShield) Result {
	if !cfg.Enabled || len(raw) == 0 {
		return Result{Content: raw, PipelineUsed: PipelineNone}
	}
	if cfg.MaxShieldBytes > 0 && int64(len(raw)) > cfg.MaxShieldBytes {
		return Result{Content: raw, PipelineUsed: PipelineNone}
	}
	pipe := classifyPipeline(contentType)
	if pipe == PipelineNone {
		return Result{Content: raw, PipelineUsed: PipelineNone}
	}
	if pipe == PipelineSVG {
		return e.rewriteSVG(raw)
	}

	doc, err := html.Parse(bytes.NewReader(raw))
	if err != nil {
		return Result{Content: raw, PipelineUsed: pipe}
	}

	res := Result{PipelineUsed: pipe}
	sanitizeHTMLNode(doc, e, cfg, &res, false, 0)
	if !res.Rewritten {
		return Result{Content: raw, PipelineUsed: pipe}
	}
	var out bytes.Buffer
	if err := html.Render(&out, doc); err != nil {
		return Result{Content: raw, PipelineUsed: pipe}
	}
	res.Content = out.Bytes()
	return res
}

func (e *Engine) rewriteSVG(raw []byte) Result {
	res := Result{PipelineUsed: PipelineSVG}
	ctxNode := &html.Node{Type: html.ElementNode, Data: "body", DataAtom: atom.Body}
	nodes, err := html.ParseFragment(bytes.NewReader(raw), ctxNode)
	if err != nil {
		res.Rewritten = true
		res.SVGHits = 1
		res.Content = nil
		return res
	}
	root := &html.Node{Type: html.DocumentNode}
	for _, n := range nodes {
		root.AppendChild(n)
	}
	sanitizeSVGNode(root, &res, 0)
	if !res.Rewritten {
		res.Content = raw
		return res
	}
	var out bytes.Buffer
	for c := root.FirstChild; c != nil; c = c.NextSibling {
		if err := html.Render(&out, c); err != nil {
			res.Content = nil
			return res
		}
	}
	res.Content = out.Bytes()
	return res
}

func sanitizeSVGNode(n *html.Node, res *Result, depth int) {
	if n == nil || depth > maxHTMLDepth {
		return
	}
	var children []*html.Node
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		children = append(children, c)
	}
	for _, c := range children {
		if c.Type == html.ElementNode {
			tag := strings.ToLower(strings.TrimSpace(c.Data))
			if isBlockedSVGElement(tag) || isDangerousSVGAnimation(tag, c.Attr) {
				n.RemoveChild(c)
				res.SVGHits++
				res.Rewritten = true
				continue
			}
			kept := make([]html.Attribute, 0, len(c.Attr))
			for _, a := range c.Attr {
				key := strings.ToLower(strings.TrimSpace(a.Key))
				if strings.HasPrefix(key, "on") || isDangerousSVGAttrURI(key, a.Val) {
					res.SVGHits++
					res.Rewritten = true
					continue
				}
				kept = append(kept, a)
			}
			c.Attr = kept
		}
		sanitizeSVGNode(c, res, depth+1)
	}
}

func isBlockedSVGElement(tag string) bool {
	switch tag {
	case "script", "foreignobject", "iframe", "object", "embed", "style", "handler":
		return true
	default:
		return false
	}
}

func isDangerousSVGAnimation(tag string, attrs []html.Attribute) bool {
	switch tag {
	case "animate", "set", "animatetransform", "animatemotion":
		for _, a := range attrs {
			k := strings.ToLower(strings.TrimSpace(a.Key))
			if k == "attributename" {
				target := strings.ToLower(stripSVGWhitespaceAndControls(a.Val))
				if strings.HasPrefix(target, "on") || target == "href" || target == "xlink:href" || target == "src" || target == "action" || target == "formaction" {
					return true
				}
			}
		}
	}
	return false
}

func isDangerousSVGAttrURI(key, val string) bool {
	switch key {
	case "href", "xlink:href", "src", "action", "formaction":
		norm := strings.ToLower(stripSVGWhitespaceAndControls(val))
		return strings.HasPrefix(norm, "javascript:") || strings.HasPrefix(norm, "vbscript:") || strings.HasPrefix(norm, "data:")
	default:
		return false
	}
}

func stripSVGWhitespaceAndControls(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func sanitizeHTMLNode(n *html.Node, e *Engine, cfg config.BrowserShield, res *Result, inScript bool, depth int) {
	if n == nil || depth > maxHTMLDepth {
		return
	}
	nextInScript := inScript || (n.Type == html.ElementNode && strings.EqualFold(n.Data, "script"))

	var children []*html.Node
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		children = append(children, c)
	}
	for _, c := range children {
		if c.Type == html.CommentNode && cfg.StripHiddenTraps {
			if e.trapCommentRe.MatchString(c.Data) || cfg.Strictness == config.ShieldStrictnessStrict {
				n.RemoveChild(c)
				res.TrapHits++
				res.Rewritten = true
				continue
			}
		}
		if c.Type == html.ElementNode {
			if cfg.StripHiddenTraps && isHiddenTrapElement(c) {
				n.RemoveChild(c)
				res.TrapHits++
				res.Rewritten = true
				continue
			}
			if cfg.StripTrackingPixels && isTrackingPixel(c) {
				n.RemoveChild(c)
				res.TrackingHits++
				res.Rewritten = true
				continue
			}
			if cfg.StripExtensionProbing && !nextInScript {
				for i := range c.Attr {
					if e.extProbeRe.MatchString(c.Attr[i].Val) {
						c.Attr[i].Val = e.extProbeRe.ReplaceAllString(c.Attr[i].Val, "blocked-extension://")
						res.ExtensionHits++
						res.Rewritten = true
					}
				}
			}
		}
		sanitizeHTMLNode(c, e, cfg, res, nextInScript, depth+1)
	}
	if !nextInScript && cfg.StripExtensionProbing && n.Type == html.TextNode && e.extProbeRe.MatchString(n.Data) {
		n.Data = e.extProbeRe.ReplaceAllString(n.Data, "blocked-extension://")
		res.ExtensionHits++
		res.Rewritten = true
	}
}

func isHiddenTrapElement(n *html.Node) bool {
	if strings.EqualFold(n.Data, "template") {
		return true
	}
	for _, a := range n.Attr {
		k := strings.ToLower(a.Key)
		v := strings.ToLower(a.Val)
		if k == "hidden" || (k == "aria-hidden" && v == "true") {
			return true
		}
		if k == "style" {
			compact := strings.ReplaceAll(v, " ", "")
			if strings.Contains(compact, "display:none") ||
				strings.Contains(compact, "visibility:hidden") ||
				strings.Contains(compact, "opacity:0;") || strings.HasSuffix(compact, "opacity:0") ||
				strings.Contains(compact, "font-size:0") {
				return true
			}
		}
	}
	return false
}

func isTrackingPixel(n *html.Node) bool {
	if strings.EqualFold(n.Data, "link") {
		for _, a := range n.Attr {
			if strings.EqualFold(a.Key, "rel") {
				rel := strings.ToLower(a.Val)
				if strings.Contains(rel, "prefetch") || strings.Contains(rel, "pingback") {
					return true
				}
			}
		}
		return false
	}
	if !strings.EqualFold(n.Data, "img") {
		return false
	}
	var w, h string
	for _, a := range n.Attr {
		switch strings.ToLower(a.Key) {
		case "width":
			w = strings.TrimSpace(a.Val)
		case "height":
			h = strings.TrimSpace(a.Val)
		}
	}
	return (w == "0" || w == "1") && (h == "0" || h == "1")
}

func classifyPipeline(contentType string) Pipeline {
	mt, _, err := mime.ParseMediaType(strings.TrimSpace(contentType))
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(contentType))
	} else {
		mt = strings.ToLower(mt)
	}
	switch mt {
	case "text/html":
		return PipelineHTML
	case "application/xhtml+xml":
		return PipelineXHTML
	case "image/svg+xml":
		return PipelineSVG
	default:
		return PipelineNone
	}
}

// ExtractTextAndTraps extracts visible readable HTML text (skipping <script> and
// <style>) separately from hidden/concealed DOM text so Fetch proxy scans both.
func ExtractTextAndTraps(raw []byte) (visible string, hidden string) {
	doc, err := html.Parse(bytes.NewReader(raw))
	if err != nil {
		return string(raw), ""
	}
	var visBuf, hidBuf strings.Builder
	walkHTMLText(doc, &visBuf, &hidBuf, false, false, 0)
	return strings.TrimSpace(visBuf.String()), strings.TrimSpace(hidBuf.String())
}

func walkHTMLText(n *html.Node, vis, hid *strings.Builder, skip, concealed bool, depth int) {
	if n == nil || depth > maxHTMLDepth {
		return
	}
	if n.Type == html.CommentNode {
		if t := strings.TrimSpace(n.Data); t != "" {
			hid.WriteString(t)
			hid.WriteByte('\n')
		}
		return
	}
	if n.Type == html.ElementNode {
		if strings.EqualFold(n.Data, "script") || strings.EqualFold(n.Data, "style") {
			skip = true
		}
		if isHiddenTrapElement(n) {
			concealed = true
		}
	}
	if n.Type == html.TextNode && !skip {
		if t := strings.TrimSpace(n.Data); t != "" {
			if concealed {
				hid.WriteString(t)
				hid.WriteByte('\n')
			} else {
				vis.WriteString(t)
				vis.WriteByte(' ')
			}
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		walkHTMLText(c, vis, hid, skip, concealed, depth+1)
	}
}
