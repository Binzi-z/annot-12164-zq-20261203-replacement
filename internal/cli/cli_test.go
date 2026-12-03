package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestCLIAuditSample(t *testing.T) {
	code, out, errOut := runCLI(t, "audit", "-inventory", "../../task/sample.json")
	if code != 0 {
		t.Fatalf("audit exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "缺修复项 1") {
		t.Errorf("missing summary not found in output:\n%s", out)
	}
	if !strings.Contains(out, "missing|app-a|dep-r3") {
		t.Errorf("expected dep-r3 finding in output")
	}
}

func TestCLIAuditFixtureJSON(t *testing.T) {
	code, out, errOut := runCLI(t, "audit", "-inventory", "../audit/testdata/acceptance.json", "-json")
	if code != 0 {
		t.Fatalf("audit -json exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, `"validCertificateCount": 9`) {
		head := out
		if len(head) > 400 {
			head = head[:400]
		}
		t.Errorf("JSON report missing certificate count:\n%s", head)
	}
}

func TestCLIUnknownCommand(t *testing.T) {
	code, _, errOut := runCLI(t, "frobnicate")
	if code != 2 {
		t.Errorf("unknown command exit=%d, want 2", code)
	}
	if !strings.Contains(errOut, "unknown subcommand") {
		t.Errorf("stderr should name the unknown subcommand, got %q", errOut)
	}
}

func TestCLIAcceptance(t *testing.T) {
	code, out, errOut := runCLI(t, "acceptance")
	if code != 0 {
		t.Fatalf("acceptance exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "ALL CHECKS PASSED") {
		t.Fatal("acceptance narrative did not report all checks passed")
	}
}

func TestCLIScenarioSample(t *testing.T) {
	code, out, errOut := runCLI(t, "scenario", "-inventory", "../../task/sample.json")
	if code != 0 {
		t.Fatalf("scenario exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "SAMPLE SCENARIO OK") {
		t.Fatal("sample scenario did not report OK")
	}
	if !strings.Contains(out, "missing|app-a|dep-r4") || !strings.Contains(out, "repair-withdrawn") {
		t.Fatal("scenario output should explain the dep-r4 repair-withdrawn addition")
	}
}

func TestCLIDiff(t *testing.T) {
	dir := t.TempDir()
	oldP := filepath.Join(dir, "old.json")
	newP := filepath.Join(dir, "new.json")
	oldDoc := `{"instances":[{"id":"app1","kind":"deployment"},{"id":"lib1","component":"c","revision":1}],"edges":[{"from":"app1","to":"lib1"}],"verifiedRepairs":[{"component":"c","revision":2}]}`
	newDoc := `{"instances":[{"id":"app1","kind":"deployment"},{"id":"lib1","component":"c","revision":2}],"edges":[{"from":"app1","to":"lib1"}],"verifiedRepairs":[{"component":"c","revision":2}]}`
	if err := os.WriteFile(oldP, []byte(oldDoc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newP, []byte(newDoc), 0o644); err != nil {
		t.Fatal(err)
	}
	outP := filepath.Join(dir, "diff.json")
	code, out, errOut := runCLI(t, "diff", "-old", oldP, "-new", newP, "-out", outP)
	if code != 0 {
		t.Fatalf("diff exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "version-became-fixed") {
		t.Fatalf("diff output should explain version-became-fixed:\n%s", out)
	}
	if _, err := os.Stat(outP); err != nil {
		t.Fatalf("expected JSON diff file: %v", err)
	}
}

func TestCLIScaleSmall(t *testing.T) {
	code, out, errOut := runCLI(t, "scale", "-n", "30")
	if code != 0 {
		t.Fatalf("scale exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "INVARIANTS OK") {
		t.Fatal("small scale run did not report invariants OK")
	}
	if !strings.Contains(out, "实际重查: 去重实例 3") {
		t.Fatal("scale output should report the 3-instance re-query cone")
	}
}
