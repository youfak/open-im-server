package logsafe

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

const (
	assertFieldKeysChildEnv  = "OPENIM_LOGFSAFE_ASSERT_FIELD_KEYS_CHILD"
	assertFieldKeysTestName  = "TestAssertFieldKeysFailsFastBeforeCallerTypeAssertion"
	assertFieldKeysMismatch  = `unexpected log key "actualKey"`
	assertFieldKeysAfterLine = "assertFieldKeys returned after the key mismatch"
)

// assertFieldKeys must fail fast (t.Fatalf) on a key mismatch. Before the fix
// it used t.Errorf, returned to the caller, and callers immediately panicked
// on the missing key's type assertion. The child process drives the mismatch
// with deliberately wrong keys; it must fail with assertFieldKeys' message and
// exit without panicking.
func TestAssertFieldKeysFailsFastBeforeCallerTypeAssertion(t *testing.T) {
	if os.Getenv(assertFieldKeysChildEnv) == "1" {
		m := map[string]any{"actualKey": "value"}
		assertFieldKeys(t, m, "expectedKey")
		// If assertFieldKeys returned past the mismatch, this mimics the
		// caller type assertion that used to panic.
		_ = m["expectedKey"].(string)
		t.Fatal(assertFieldKeysAfterLine + "; it must fail fast")
		return
	}

	child := exec.Command(os.Args[0], "-test.run=^"+assertFieldKeysTestName+"$")
	child.Env = append(os.Environ(), assertFieldKeysChildEnv+"=1")
	out, err := child.CombinedOutput()
	if err == nil {
		t.Fatalf("child process passed; a mismatched assertFieldKeys call must fail the test\n%s", out)
	}
	output := string(out)

	if !strings.Contains(output, assertFieldKeysMismatch) {
		t.Fatalf("child did not fail with the assertFieldKeys mismatch message %q\n%s", assertFieldKeysMismatch, output)
	}
	if !strings.Contains(output, "--- FAIL: "+assertFieldKeysTestName) {
		t.Fatalf("child did not mark %s as FAIL\n%s", assertFieldKeysTestName, output)
	}
	if strings.Contains(output, "--- PASS") {
		t.Fatalf("child reported a passing test\n%s", output)
	}
	if strings.Contains(output, "panic:") || strings.Contains(output, "interface conversion") {
		t.Fatalf("assertFieldKeys returned to the caller and the child panicked instead of failing fast\n%s", output)
	}
	if strings.Contains(output, assertFieldKeysAfterLine) {
		t.Fatalf("execution continued after the key mismatch instead of failing fast\n%s", output)
	}
}
