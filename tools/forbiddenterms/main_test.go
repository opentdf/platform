package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestFindForbiddenTermsInText_CatchesVariants(t *testing.T) {
	t.Parallel()

	cases := []struct {
		line string
		want []string
	}{
		{"// See DSPX-3998.", []string{"DSPX"}},
		{"// TODO(DSPX-TBD): upgrade", []string{"DSPX"}},
		{"// DHP integration", []string{"DHP"}},
		{"// DSP service", []string{"DSP"}},
		{`name := "dspx-search-alpha"`, []string{"dspx"}},
		{`uri := "https://DSPX-Search-Beta.example.com"`, []string{"DSPX"}},
		{`selector := ".dspx_scs_selector"`, []string{"dspx"}},
		{"func getDspClient() {}", []string{"Dsp"}},
		{"func newDSPXHandler() {}", []string{"DSPX"}},
		{"var dhpConfig string", []string{"dhp"}},
		{"var DHPClient any", []string{"DHP"}},
		{"var my_dsp_value = 1", []string{"dsp"}},
		{"# Streaming encrypt/decrypt (dsp2)", []string{"dsp2"}},
	}

	for _, tc := range cases {
		matches := findForbiddenTermsInText(tc.line)
		got := make([]string, 0, len(matches))
		for _, m := range matches {
			got = append(got, m.term)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("findForbiddenTermsInText(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}
}

func TestFindForbiddenTermsInText_AvoidsFalsePositives(t *testing.T) {
	t.Parallel()

	cleanLines := []string{
		"func ConvertToECDHPublicKey(key any) (*ecdh.PublicKey, error)",
		"ecdhPub, err := pub.ECDH()",
		"der, err := marshalHybridSPKI(oid, raw)",
		"oid, raw, err := parseHybridSPKI(der)",
		"func uuidSplitIDGenerator() string",
		"foundSplits := make(map[string]bool)",
		"expectedSplits := 2",
		"secondsPerMinute = 60",
		"func TestDPoPTransport_AddsProofToRequests(t *testing.T)",
		"func TestLogKeyFiles_OnlyReadsPEMs(t *testing.T)",
		"func TestManifest_OversizedSpecNameDoesNotFallBack(t *testing.T)",
		`ErrMissingRequiredSpecifiedRule = errors.New("unspecified")`,
		"dhParams := loadParams()",
		"headspace loudspeaker bedspread",
		"MIHuAgEAMBAGByqGSM49AgEGBSuBBAAjBIHWMIHTAgEBBEIBcSjsoIDSPoj81S45",
	}

	for _, line := range cleanLines {
		if matches := findForbiddenTermsInText(line); len(matches) != 0 {
			t.Errorf("findForbiddenTermsInText(%q) = %v, want empty", line, matches)
		}
	}
}

func TestCheckText_CatchesForbiddenTermInPath(t *testing.T) {
	t.Parallel()

	violations := checkText("service/dspx_helper.go", "package service\n")
	if len(violations) != 1 {
		t.Fatalf("got %d violations, want 1", len(violations))
	}
	if !violations[0].inPath || violations[0].term != "dspx" {
		t.Errorf("unexpected violation: %+v", violations[0])
	}
}

func TestIsExcluded(t *testing.T) {
	t.Parallel()

	excluded := []string{
		"sdk/CHANGELOG.md",
		"service/CHANGELOG.md",
		"sdk/go.sum",
		"service/kas/access/testdata/cert.pem",
		"tools/forbiddenterms/main.go",
		"./tools/forbiddenterms/main_test.go",
	}
	for _, p := range excluded {
		if !isExcluded(p) {
			t.Errorf("isExcluded(%q) = false, want true", p)
		}
	}

	included := []string{
		"sdk/tdf.go",
		"otdfctl/e2e/streaming.bats",
		".docs-drift.yaml",
	}
	for _, p := range included {
		if isExcluded(p) {
			t.Errorf("isExcluded(%q) = true, want false", p)
		}
	}
}

func TestCheckFile_SkipsBinaryAndReportsText(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	bad := filepath.Join(dir, "example.go")
	if err := os.WriteFile(bad, []byte("package main\n// ref DSPX-1234\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "blob.dat")
	if err := os.WriteFile(bin, []byte{0x00, 0x01, 'D', 'S', 'P', 'X', 0x00}, 0o600); err != nil {
		t.Fatal(err)
	}

	violations, err := checkFile(bad, "example.go")
	if err != nil {
		t.Fatal(err)
	}
	if len(violations) != 1 || violations[0].line != 2 || violations[0].term != "DSPX" {
		t.Fatalf("unexpected violations: %+v", violations)
	}

	binViolations, err := checkFile(bin, "blob.dat")
	if err != nil {
		t.Fatal(err)
	}
	if len(binViolations) != 0 {
		t.Fatalf("expected 0 violations for binary file, got %+v", binViolations)
	}
}

func TestRun_ExplicitPaths(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.go")
	if err := os.WriteFile(bad, []byte("package main\n// DHP ref\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	clean := filepath.Join(dir, "clean.go")
	if err := os.WriteFile(clean, []byte("package main\n// clean\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if code := run(t.Context(), []string{"-root", dir, "clean.go"}, &buf); code != 0 {
		t.Fatalf("clean run exited %d: %s", code, buf.String())
	}

	buf.Reset()
	if code := run(t.Context(), []string{"-root", dir, "bad.go"}, &buf); code != 1 {
		t.Fatalf("bad run exited %d, want 1: %s", code, buf.String())
	}
	if !bytes.Contains(buf.Bytes(), []byte("bad.go:2:4: forbidden term \"DHP\"")) {
		t.Errorf("unexpected output: %s", buf.String())
	}
}
