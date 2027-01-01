package logsafe

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// passwordRefRe matches a password variable reference such as
// $$MONGO_OPENIM_PASSWORD, $MONGO_INITDB_ROOT_PASSWORD or
// ${MONGO_OPENIM_PASSWORD}.
var passwordRefRe = regexp.MustCompile(`\$+\{?[A-Z_]*PASSWORD`)

// TestDeploymentManifestsDoNotPrintADatabasePassword keeps the deployment
// manifests from printing a database password into the container log
// (DEC-81 B4). The password stays available from the configured environment
// variable or secret, so the print statement carries no value any more.
func TestDeploymentManifestsDoNotPrintADatabasePassword(t *testing.T) {
	files := []string{
		filepath.Join("..", "..", "..", "docker-compose.yml"),
		filepath.Join("..", "..", "..", "deployments", "deploy", "mongo-statefulset.yml"),
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, "print(") && passwordRefRe.MatchString(line) {
				t.Errorf("%s:%d prints a password variable: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}

// TestDeploymentManifestGuardDetectsAPasswordPrint is the self test of the
// guard above: it must report the statement as it was written before the fix
// and must stay silent on the redacted statement.
func TestDeploymentManifestGuardDetectsAPasswordPrint(t *testing.T) {
	before := `        print(\"Password: $$MONGO_OPENIM_PASSWORD\");`
	if !strings.Contains(before, "print(") || !passwordRefRe.MatchString(before) {
		t.Fatal("the guard does not detect the statement as it was written before the fix")
	}
	after := `        print(\"Password: redacted, read it from the configured MONGO_OPENIM_PASSWORD environment variable\");`
	if strings.Contains(after, "print(") && passwordRefRe.MatchString(after) {
		t.Fatal("the guard reports the redacted statement")
	}
}
