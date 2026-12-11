// Command forbiddenterms checks repository source files, comments, and paths
// for forbidden DHP/DSP/DSPX references.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const (
	binarySniffBytes = 8192

	exitOK         = 0
	exitViolations = 1
	exitError      = 2
)

var excludedPaths = map[string]struct{}{
	"tools/forbiddenterms/main.go":      {},
	"tools/forbiddenterms/main_test.go": {},
}

var excludedBasenames = map[string]struct{}{
	"CHANGELOG.md":      {},
	"go.sum":            {},
	"go.work.sum":       {},
	"package-lock.json": {},
	"buf.lock":          {},
}

var excludedExtensions = map[string]struct{}{
	".bin":  {},
	".crt":  {},
	".der":  {},
	".gif":  {},
	".gz":   {},
	".ico":  {},
	".jpeg": {},
	".jpg":  {},
	".key":  {},
	".p12":  {},
	".pdf":  {},
	".pem":  {},
	".pfx":  {},
	".png":  {},
	".tar":  {},
	".tdf":  {},
	".tgz":  {},
	".wasm": {},
	".webp": {},
	".zip":  {},
}

type termMatch struct {
	col  int
	term string
}

type violation struct {
	path   string
	line   int
	col    int
	term   string
	inPath bool
}

func (v violation) format() string {
	if v.inPath {
		return fmt.Sprintf("%s: forbidden term %q in file path (avoid references to DHP/DSP)", v.path, v.term)
	}
	return fmt.Sprintf("%s:%d:%d: forbidden term %q (avoid references to DHP/DSP)", v.path, v.line, v.col, v.term)
}

func isExcluded(relPath string) bool {
	normalized := filepath.ToSlash(relPath)
	for strings.HasPrefix(normalized, "./") {
		normalized = normalized[2:]
	}
	if _, ok := excludedPaths[normalized]; ok {
		return true
	}
	if _, ok := excludedBasenames[filepath.Base(normalized)]; ok {
		return true
	}
	if _, ok := excludedExtensions[strings.ToLower(filepath.Ext(normalized))]; ok {
		return true
	}
	return false
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isLower(b byte) bool {
	return b >= 'a' && b <= 'z'
}

func isUpper(b byte) bool {
	return b >= 'A' && b <= 'Z'
}

func isLowerOrDigit(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func isForbiddenPart(part string) bool {
	lower := strings.ToLower(part)
	return strings.HasPrefix(lower, "dhp") || strings.HasPrefix(lower, "dsp")
}

// findForbiddenTermsInText splits text into ASCII alphanumeric tokens and then
// splits each token on camelCase / PascalCase / acronym boundaries so
// identifiers like `dspClient`, `DSPXHandler`, and `getDHP` are caught while
// unrelated words like `ecdhPub`, `marshalHybridSPKI`, `foundSplits`, and
// `secondsPerMinute` do not produce false positives.
func findForbiddenTermsInText(text string) []termMatch {
	var matches []termMatch
	n := len(text)
	for i := 0; i < n; {
		if !isASCIIAlphaNum(text[i]) {
			i++
			continue
		}
		tokStart := i
		for i < n && isASCIIAlphaNum(text[i]) {
			i++
		}
		token := text[tokStart:i]

		partStart := 0
		for j := 1; j < len(token); j++ {
			camelBoundary := isLowerOrDigit(token[j-1]) && isUpper(token[j])
			acronymBoundary := isUpper(token[j-1]) && isUpper(token[j]) && j+1 < len(token) && isLower(token[j+1])
			if camelBoundary || acronymBoundary {
				part := token[partStart:j]
				if isForbiddenPart(part) {
					matches = append(matches, termMatch{
						col:  tokStart + partStart + 1,
						term: part,
					})
				}
				partStart = j
			}
		}
		lastPart := token[partStart:]
		if isForbiddenPart(lastPart) {
			matches = append(matches, termMatch{
				col:  tokStart + partStart + 1,
				term: lastPart,
			})
		}
	}
	return matches
}

func checkText(relPath, content string) []violation {
	var violations []violation
	for _, m := range findForbiddenTermsInText(relPath) {
		violations = append(violations, violation{
			path:   relPath,
			term:   m.term,
			inPath: true,
		})
	}
	lines := strings.Split(content, "\n")
	for idx, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		for _, m := range findForbiddenTermsInText(line) {
			violations = append(violations, violation{
				path: relPath,
				line: idx + 1,
				col:  m.col,
				term: m.term,
			})
		}
	}
	return violations
}

func checkFile(fullPath, relPath string) ([]violation, error) {
	if isExcluded(relPath) {
		return nil, nil
	}
	info, err := os.Lstat(fullPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil
	}
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, err
	}
	sniffLen := min(len(raw), binarySniffBytes)
	if bytes.IndexByte(raw[:sniffLen], 0) >= 0 || !utf8.Valid(raw) {
		return nil, nil
	}
	return checkText(relPath, string(raw)), nil
}

func gitRepoFiles(ctx context.Context, root string) ([]string, error) {
	cmd := exec.CommandContext(ctx, "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-files: %w", err)
	}
	if len(out) == 0 {
		return nil, nil
	}
	parts := bytes.Split(out, []byte{0})
	files := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) > 0 {
			files = append(files, string(p))
		}
	}
	return files, nil
}

func run(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("forbiddenterms", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rootFlag := fs.String("root", ".", "Repository root directory")
	if err := fs.Parse(args); err != nil {
		return exitError
	}

	root, err := filepath.Abs(*rootFlag)
	if err != nil {
		fmt.Fprintf(stderr, "resolve root %q: %v\n", *rootFlag, err)
		return exitError
	}

	relPaths := fs.Args()
	if len(relPaths) == 0 {
		relPaths, err = gitRepoFiles(ctx, root)
		if err != nil {
			fmt.Fprintf(stderr, "%v\n", err)
			return exitError
		}
	}

	var violations []violation
	for _, relPath := range relPaths {
		fullPath := relPath
		if !filepath.IsAbs(fullPath) {
			fullPath = filepath.Join(root, relPath)
		}
		displayPath := relPath
		if abs, absErr := filepath.Abs(fullPath); absErr == nil {
			if rel, relErr := filepath.Rel(root, abs); relErr == nil && !strings.HasPrefix(rel, "..") {
				displayPath = filepath.ToSlash(rel)
			}
		}
		fileViolations, checkErr := checkFile(fullPath, displayPath)
		if checkErr != nil {
			fmt.Fprintf(stderr, "check %s: %v\n", displayPath, checkErr)
			return exitError
		}
		violations = append(violations, fileViolations...)
	}

	for _, v := range violations {
		fmt.Fprintln(stderr, v.format())
	}
	if len(violations) > 0 {
		fmt.Fprintf(stderr, "Found %d forbidden DHP/DSP reference(s).\n", len(violations))
		return exitViolations
	}
	return exitOK
}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stderr))
}
