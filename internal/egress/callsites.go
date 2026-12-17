// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// CheckUntrackedCallSites walks Go source under root and reports any non-test
// file that constructs outbound network clients/dialers without being listed in
// at least one registered Path's CodePaths. This catches new unregistered
// egress implementations instead of accepting them silently.
func CheckUntrackedCallSites(root string, reg *Registry) ([]Finding, error) {
	if reg == nil {
		return nil, fmt.Errorf("egress: nil registry")
	}
	if strings.TrimSpace(root) == "" {
		return nil, fmt.Errorf("egress: source root is required")
	}
	tracked := map[string]bool{}
	for _, p := range reg.Entries() {
		for _, cp := range p.CodePaths {
			tracked[filepath.ToSlash(filepath.Clean(cp))] = true
		}
	}

	findings := make([]Finding, 0)
	err := filepath.WalkDir(root, func(full string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		name := d.Name()
		if d.IsDir() {
			switch name {
			case ".git", ".freebuff", ".cloud-attachments", "vendor", "node_modules", "testdata", "docs", "deploy", "configs", "examples":
				if full != root {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, full)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		indicators, err := networkIndicators(full)
		if err != nil {
			return fmt.Errorf("egress: parse %s: %w", rel, err)
		}
		if len(indicators) == 0 || tracked[rel] {
			return nil
		}
		findings = append(findings, Finding{
			File:     rel,
			Category: "untracked_outbound_connection",
			Severity: "high",
			Message: fmt.Sprintf("source file %s contains outbound network call sites (%s) but is not referenced by any registered egress path",
				rel, strings.Join(indicators, ", ")),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		return findings[i].Message < findings[j].Message
	})
	return findings, nil
}

func networkIndicators(filename string) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, nil, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	imports := map[string]string{}
	for _, imp := range file.Imports {
		importPath := strings.Trim(imp.Path.Value, `"`)
		alias := path.Base(importPath)
		if imp.Name != nil {
			alias = imp.Name.Name
		}
		if alias == "_" || alias == "." {
			continue
		}
		imports[alias] = importPath
	}
	found := map[string]bool{}
	add := func(name string) { found[name] = true }

	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.SelectorExpr:
			if id, ok := node.X.(*ast.Ident); ok {
				if importPath, ok := imports[id.Name]; ok {
					switch importPath {
					case "net/http":
						switch node.Sel.Name {
						case "Client", "Transport", "DefaultTransport", "DefaultClient":
							add("http." + node.Sel.Name)
						}
					case "net":
						switch node.Sel.Name {
						case "Dialer", "DefaultResolver":
							add("net." + node.Sel.Name)
						}
					case "github.com/gobwas/ws":
						if node.Sel.Name == "Dialer" {
							add("ws.Dialer")
						}
					}
				}
			}
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok {
				if importPath, ok := imports[id.Name]; ok {
					switch importPath {
					case "net/http":
						switch sel.Sel.Name {
						case "Get", "Post", "PostForm", "Head", "NewRequest", "NewRequestWithContext":
							add("http." + sel.Sel.Name)
						}
					case "net":
						switch sel.Sel.Name {
						case "Dial", "DialTimeout", "DialTCP", "DialUDP", "DialUnix", "LookupHost", "LookupIP", "LookupIPAddr", "LookupCNAME", "ResolveIPAddr":
							add("net." + sel.Sel.Name)
						}
					case "crypto/tls":
						switch sel.Sel.Name {
						case "Dial", "DialWithDialer", "Client", "Dialer":
							add("tls." + sel.Sel.Name)
						}
					}
				}
			}
			if sel.Sel.Name == "Do" && imports["http"] == "net/http" {
				// HTTP client consumption can hide network activity even when the
				// client was constructed in another helper. Restrict to files
				// importing net/http so sync.Once.Do is not flagged.
				add(".Do")
			}
			if sel.Sel.Name == "LookupHost" {
				add(".LookupHost")
			}
			if call, ok := sel.X.(*ast.CallExpr); ok {
				if inner, ok := call.Fun.(*ast.SelectorExpr); ok && inner.Sel.Name == "Client" && sel.Sel.Name == "Do" {
					add("endpoint.Client.Do")
				}
			}
		}
		return true
	})
	out := make([]string, 0, len(found))
	for k := range found {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}
