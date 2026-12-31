// Copyright © 2023 OpenIM. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package outbox

// This file is the topology-assertion slice of ADR 0032 §16.4.
//
// Read-only finding: neither internal/outbox nor internal/acceptance implements
// a topology probe (hello / isMaster / setName) or an explicit fail-closed on a
// standalone deployment yet, and neither uses a multi-document transaction.
// 拓扑探测与显式失败关闭尚未实现，本测试只防止静默降级依赖被引入:
//
// The tools transaction helper silently degrades on a standalone deployment:
// mongoutil.NewMongoTx and mongoutil.NewMongo (github.com/openimsdk/tools/db/tx)
// return without error and without a warning when isMaster reports no setName,
// and Transaction then runs fn(ctx) directly (tools db/mongoutil/tx.go).
// Importing or calling it here would silently drop the transaction semantics of
// these two packages on a standalone deployment. This guard therefore fails
// closed on exactly that dependency:
//
//   - no production file may import github.com/openimsdk/tools/db/tx;
//   - no production file may reference mongoutil.NewMongoTx, mongoutil.NewMongo
//     or mongoutil.Transaction;
//   - no production file may select Transaction or WithTransaction.
//
// It does not assert that a topology probe exists: adding one is an
// implementation change outside this test-only slice. The guard is
// source-level, so it reads the files from disk; go test -overlay only
// replaces the compiler input and cannot red it. Its detection logic is
// therefore pinned by a positive control test below.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	guardMongoutilImportPath = "github.com/openimsdk/tools/db/mongoutil"
	guardTxImportPath        = "github.com/openimsdk/tools/db/tx"
)

var guardBannedMongoutil = map[string]bool{"NewMongoTx": true, "NewMongo": true, "Transaction": true}

var guardBannedSelectors = map[string]bool{"Transaction": true, "WithTransaction": true}

// transactionDependencyViolations scans the production files of one package
// directory and returns one message per banned dependency, together with how
// many production files were scanned and whether mongo.go was among them.
func transactionDependencyViolations(t *testing.T, dir string) (violations []string, production int, sawMongo bool) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		path := filepath.Join(dir, name)
		production++
		if name == "mongo.go" {
			sawMongo = true
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		mongoutilAliases := map[string]bool{}
		for _, imported := range file.Imports {
			importPath := strings.Trim(imported.Path.Value, "\"")
			if importPath == guardTxImportPath {
				violations = append(violations, path+": imports "+importPath+", the tools transaction helper degrades silently on a standalone deployment without setName")
			}
			if importPath == guardMongoutilImportPath {
				alias := "mongoutil"
				if imported.Name != nil && imported.Name.Name != "" {
					alias = imported.Name.Name
				}
				mongoutilAliases[alias] = true
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			selector, ok := node.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if ident, ok := selector.X.(*ast.Ident); ok && mongoutilAliases[ident.Name] && guardBannedMongoutil[selector.Sel.Name] {
				violations = append(violations, path+": references mongoutil."+selector.Sel.Name+", which degrades silently on a standalone deployment without setName")
			}
			if guardBannedSelectors[selector.Sel.Name] {
				violations = append(violations, path+": references "+selector.Sel.Name+", a mongo transaction that silently degenerates on a standalone deployment without setName")
			}
			return true
		})
	}
	return violations, production, sawMongo
}

func TestPackagesDoNotDependOnTheSilentlyDegradingMongoTransactionHelper(t *testing.T) {
	dirs := []string{".", filepath.Join("..", "acceptance")}
	for _, dir := range dirs {
		violations, production, sawMongo := transactionDependencyViolations(t, dir)
		if production == 0 || !sawMongo {
			t.Fatalf("%s: the guard must scan the production files including mongo.go, scanned %d files (mongo.go=%v)", dir, production, sawMongo)
		}
		for _, violation := range violations {
			t.Fatalf("%s (ADR 0032 §16.4): topology probing and explicit fail-closed are not implemented yet, so a silent transaction degradation must not be introduced", violation)
		}
	}
}

// TestTheTransactionDependencyGuardDetectsAViolatingPackage is the positive
// control of the guard: a fixture package that depends on the tools
// transaction helper must be flagged, so the guard can never pass by checking
// nothing. The fixture lives in t.TempDir() and never touches the repository.
func TestTheTransactionDependencyGuardDetectsAViolatingPackage(t *testing.T) {
	dir := t.TempDir()
	source := strings.Join([]string{
		"// Package fixture is a positive control for the transaction dependency guard.",
		"package fixture",
		"",
		"import (",
		"\t\"context\"",
		"",
		"\t\"github.com/openimsdk/tools/db/mongoutil\"",
		")",
		"",
		"func probe(ctx context.Context) error {",
		"\treturn mongoutil.NewMongo(nil).Transaction(ctx, func(context.Context) error { return nil })",
		"}",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "mongo.go"), []byte(source), 0o600); err != nil {
		t.Fatalf("write the fixture: %v", err)
	}
	violations, production, sawMongo := transactionDependencyViolations(t, dir)
	if production == 0 || !sawMongo {
		t.Fatalf("the fixture must be scanned as a production package with mongo.go, got %d files (mongo.go=%v)", production, sawMongo)
	}
	if len(violations) == 0 {
		t.Fatalf("the guard must detect a package that depends on the tools transaction helper")
	}
	found := false
	for _, violation := range violations {
		if strings.Contains(violation, "NewMongo") || strings.Contains(violation, "Transaction") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the violations must name the banned dependency, got %v", violations)
	}
}
