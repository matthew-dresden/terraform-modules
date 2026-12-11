package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	pinCutoff    = "2026-12-05T00:00:00Z"
	pinAddress   = "hashicorp/local"
	pinVersion   = "2.9.1"
	pinLate      = "2.9.2"
	pinHigh      = "2.10.0"
	pinTableName = "provider-checksums.json"
	moduleDir    = "mod"
	rootDir      = "mod/examples/basic"
)

// requiredPlatformsLiteral is the spec list, written out so the tests do not derive it from the code under test.
var requiredPlatformsLiteral = []string{"linux_amd64", "linux_arm64", "darwin_arm64", "darwin_amd64"}

var pinPlatforms = []string{"linux_amd64", "linux_arm64", "darwin_arm64", "darwin_amd64", "windows_amd64"}

// pinZips returns one distinct, syntactically valid digest per official zip of a version.
func pinZips(version string, start int) map[string]string {
	zips := map[string]string{}
	for i, platform := range pinPlatforms {
		zips[fmt.Sprintf("terraform-provider-local_%s_%s.zip", version, platform)] = fmt.Sprintf("%064x", start+i)
	}
	return zips
}

func pinEntry(published, version string, start int) Entry {
	return Entry{PublishedAt: published, SHA256SumsURL: "https://example.test/s", SHA256Sums: pinZips(version, start)}
}

func pinTable() Table {
	return Table{
		Cutoff: pinCutoff,
		Providers: map[string]map[string]Entry{
			pinAddress: {
				pinVersion: pinEntry("2026-09-10T15:54:56Z", pinVersion, 1),
				pinLate:    pinEntry("2026-12-06T10:00:00Z", pinLate, 101),
				pinHigh:    pinEntry("2026-09-11T10:00:00Z", pinHigh, 201),
			},
		},
	}
}

func pinRequiredZH(version string, start int) []string {
	var hashes []string
	for _, platform := range requiredPlatformsLiteral {
		hashes = append(hashes, "zh:"+pinZips(version, start)[fmt.Sprintf("terraform-provider-local_%s_%s.zip", version, platform)])
	}
	return hashes
}

func pinH1() []string { return []string{"h1:a=", "h1:b=", "h1:c=", "h1:d="} }

func pinLock(version string, hashes []string) string {
	var quoted []string
	for _, h := range hashes {
		quoted = append(quoted, fmt.Sprintf("    %q,", h))
	}
	return fmt.Sprintf("provider \"registry.terraform.io/hashicorp/local\" {\n  version     = %q\n  constraints = %q\n  hashes = [\n%s\n  ]\n}\n", version, version, strings.Join(quoted, "\n"))
}

func pinTF(constraint string) string {
	return fmt.Sprintf("terraform {\n  required_providers {\n    local = {\n      source  = \"hashicorp/local\"\n      version = %q\n    }\n  }\n}\n", constraint)
}

func lockFor(version string, start int) string {
	return pinLock(version, append(pinH1(), pinRequiredZH(version, start)...))
}

type pinTree struct {
	t     *testing.T
	root  string
	table string
}

func writeTreeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// newPinTree builds a compliant tree: a module with a bounded constraint and one example root with an exact pin and lock.
func newPinTree(t *testing.T) *pinTree {
	t.Helper()
	root := t.TempDir()
	tree := &pinTree{t: t, root: root, table: filepath.Join(root, "scripts", "provider-pin-check", pinTableName)}
	raw, err := json.Marshal(pinTable())
	if err != nil {
		t.Fatal(err)
	}
	writeTreeFile(t, tree.table, string(raw))
	tree.write(rootDir+"/versions.tf", pinTF("= "+pinVersion))
	tree.write(rootDir+"/"+LockName, lockFor(pinVersion, 1))
	tree.write(moduleDir+"/versions.tf", pinTF(">= 2.0.0, <= "+pinVersion))
	return tree
}

func (p *pinTree) write(rel, content string) { writeTreeFile(p.t, filepath.Join(p.root, rel), content) }

func (p *pinTree) writeTable(table Table) {
	p.t.Helper()
	raw, err := json.Marshal(table)
	if err != nil {
		p.t.Fatal(err)
	}
	writeTreeFile(p.t, p.table, string(raw))
}

func (p *pinTree) check() []string {
	p.t.Helper()
	violations, err := Check(p.root, p.table)
	if err != nil {
		p.t.Fatalf("Check returned an error: %v", err)
	}
	return violations
}

func (p *pinTree) assertClean() {
	p.t.Helper()
	if violations := p.check(); len(violations) != 0 {
		p.t.Fatalf("expected no violations, got %v", violations)
	}
}

func (p *pinTree) assertViolation(fragment string) {
	p.t.Helper()
	violations := p.check()
	for _, v := range violations {
		if strings.Contains(v, fragment) {
			return
		}
	}
	p.t.Fatalf("no violation contains %q; got %v", fragment, violations)
}

func (p *pinTree) assertNoViolation(fragment string) {
	p.t.Helper()
	for _, v := range p.check() {
		if strings.Contains(v, fragment) {
			p.t.Fatalf("unexpected violation containing %q: %s", fragment, v)
		}
	}
}

func (p *pinTree) assertCheckError(fragment string) {
	p.t.Helper()
	_, err := Check(p.root, p.table)
	if err == nil {
		p.t.Fatalf("expected an error containing %q, got none", fragment)
	}
	if !strings.Contains(err.Error(), fragment) {
		p.t.Fatalf("error %q does not contain %q", err, fragment)
	}
}

func TestCompliantTreePasses(t *testing.T) {
	newPinTree(t).assertClean()
}

func TestCommentsDoNotHideOrInventProviders(t *testing.T) {
	tree := newPinTree(t)
	tree.write(moduleDir+"/versions.tf", "# local = { source = \"hashicorp/local\", version = \">= 1\" }\n"+pinTF(">= 2.0.0, <= "+pinVersion)+"/* version = \">= 2\" */\n")
	tree.assertClean()
}

func TestCommentInsideABlockDoesNotMaskALooseConstraint(t *testing.T) {
	tree := newPinTree(t)
	tree.write(rootDir+"/versions.tf", "terraform {\n  required_providers {\n    local = {\n      source  = \"hashicorp/local\"\n      version = \">= 2.0\"\n      # version = \"= "+pinVersion+"\"\n      /* version = \"= "+pinVersion+"\" */\n    }\n  }\n}\n")
	tree.assertViolation("constraint \">= 2.0\" is not an exact '= X.Y.Z' pin")
}

func TestNonExactRootConstraintFails(t *testing.T) {
	for _, constraint := range []string{"~> 2.0", ">= 2.0.0", pinVersion, ">= 2.0.0, <= " + pinVersion, "= 2.9", "= " + pinVersion + ", < 3", "= " + pinVersion + "-beta"} {
		t.Run(constraint, func(t *testing.T) {
			tree := newPinTree(t)
			tree.write(rootDir+"/versions.tf", pinTF(constraint))
			tree.assertViolation(fmt.Sprintf("constraint %q is not an exact '= X.Y.Z' pin", constraint))
		})
	}
}

func TestRootProviderWithoutVersionFails(t *testing.T) {
	tree := newPinTree(t)
	tree.write(rootDir+"/versions.tf", "terraform {\n  required_providers {\n    local = {\n      source = \"hashicorp/local\"\n    }\n  }\n}\n")
	tree.assertViolation("is not an exact '= X.Y.Z' pin")
}

func TestLegacyStringConstraintFails(t *testing.T) {
	tree := newPinTree(t)
	tree.write(rootDir+"/versions.tf", "terraform {\n  required_providers {\n    local = \"~> 2.0\"\n  }\n}\n")
	tree.assertViolation("constraint \"~> 2.0\" is not an exact")
}

func TestSecondProviderWithLooseConstraintFailsEvenWhenTheFirstIsExact(t *testing.T) {
	tree := newPinTree(t)
	tree.write(rootDir+"/versions.tf", "terraform {\n  required_providers {\n    local = {\n      source  = \"hashicorp/local\"\n      version = \"= "+pinVersion+"\"\n    }\n    time = {\n      source  = \"hashicorp/time\"\n      version = \">= 0.7\"\n    }\n  }\n}\n")
	tree.assertViolation("provider hashicorp/time constraint \">= 0.7\" is not an exact")
}

func TestMissingLockFails(t *testing.T) {
	tree := newPinTree(t)
	if err := os.Remove(filepath.Join(tree.root, rootDir, LockName)); err != nil {
		t.Fatal(err)
	}
	tree.assertViolation(rootDir + ": missing " + LockName)
}

func TestLockWithoutEntryForPinnedProviderFails(t *testing.T) {
	tree := newPinTree(t)
	tree.write(rootDir+"/"+LockName, "provider \"registry.terraform.io/hashicorp/random\" {\n  version = \"3.0.0\"\n}\n")
	tree.assertViolation("lock file has no entry for hashicorp/local (pinned " + pinVersion + ")")
}

func TestLockVersionDifferingFromPinFails(t *testing.T) {
	tree := newPinTree(t)
	tree.write(rootDir+"/versions.tf", pinTF("= 2.8.0"))
	tree.assertViolation("differs from the exact pin 2.8.0")
}

func TestLockVersionPublishedAfterCutoffFails(t *testing.T) {
	tree := newPinTree(t)
	tree.write(rootDir+"/versions.tf", pinTF("= "+pinLate))
	tree.write(rootDir+"/"+LockName, lockFor(pinLate, 101))
	tree.assertViolation("was published 2026-12-06T10:00:00Z, on or after the cutoff")
}

func TestVersionPublishedExactlyAtCutoffFails(t *testing.T) {
	tree := newPinTree(t)
	table := pinTable()
	entry := table.Providers[pinAddress][pinVersion]
	entry.PublishedAt = pinCutoff
	table.Providers[pinAddress][pinVersion] = entry
	tree.writeTable(table)
	tree.assertViolation("on or after the cutoff")
}

func TestVersionPublishedOneSecondBeforeCutoffPasses(t *testing.T) {
	tree := newPinTree(t)
	table := pinTable()
	entry := table.Providers[pinAddress][pinVersion]
	entry.PublishedAt = "2026-12-04T23:59:59Z"
	table.Providers[pinAddress][pinVersion] = entry
	tree.writeTable(table)
	tree.assertClean()
}

func TestLockVersionMissingFromTableFails(t *testing.T) {
	tree := newPinTree(t)
	tree.write(rootDir+"/versions.tf", pinTF("= 2.0.0"))
	tree.write(rootDir+"/"+LockName, lockFor("2.0.0", 1))
	tree.assertViolation("is not in the checksum table")
}

func TestUnofficialZhHashFails(t *testing.T) {
	tree := newPinTree(t)
	forged := strings.Repeat("f", 64)
	tree.write(rootDir+"/"+LockName, pinLock(pinVersion, append(append(pinH1(), pinRequiredZH(pinVersion, 1)...), "zh:"+forged)))
	tree.assertViolation("zh:" + forged + " is not in the official SHA256SUMS")
}

func TestMissingPlatformHashFails(t *testing.T) {
	for _, platform := range requiredPlatformsLiteral {
		t.Run(platform, func(t *testing.T) {
			tree := newPinTree(t)
			skip := "zh:" + pinZips(pinVersion, 1)[fmt.Sprintf("terraform-provider-local_%s_%s.zip", pinVersion, platform)]
			var hashes []string
			for _, h := range pinRequiredZH(pinVersion, 1) {
				if h != skip {
					hashes = append(hashes, h)
				}
			}
			tree.write(rootDir+"/"+LockName, pinLock(pinVersion, append(pinH1(), hashes...)))
			tree.assertViolation("no zh: hash for " + platform)
		})
	}
}

func TestFewerThanFourH1HashesFails(t *testing.T) {
	for _, count := range []int{0, 3} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			tree := newPinTree(t)
			tree.write(rootDir+"/"+LockName, pinLock(pinVersion, append(pinH1()[:count], pinRequiredZH(pinVersion, 1)...)))
			tree.assertViolation("fewer than 4 h1: hashes")
		})
	}
}

func TestModuleViolations(t *testing.T) {
	cases := map[string]struct{ content, fragment string }{
		"no upper bound":         {pinTF(">= 2.0.0"), "has no '<= X.Y.Z' upper bound"},
		"bound above the pin":    {pinTF(">= 2.0.0, <= " + pinLate), "upper bound " + pinLate + " exceeds the root pin " + pinVersion},
		"no provider constraint": {"resource \"local_file\" \"x\" {}\n", "module declares no provider constraint"},
		"provider without root pin": {
			"terraform {\n  required_providers {\n    time = {\n      source  = \"hashicorp/time\"\n      version = \"<= 0.14.2\"\n    }\n  }\n}\n",
			"provider hashicorp/time has no exact pin in the roots of " + moduleDir,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tree := newPinTree(t)
			tree.write(moduleDir+"/versions.tf", tc.content)
			tree.assertViolation(moduleDir + ": ")
			tree.assertViolation(tc.fragment)
		})
	}
}

func TestModuleBoundMayEqualOrSitBelowThePin(t *testing.T) {
	for _, bound := range []string{pinVersion, "2.5.0"} {
		tree := newPinTree(t)
		tree.write(moduleDir+"/versions.tf", pinTF(">= 2.0.0, <= "+bound))
		tree.assertClean()
	}
}

// addRoot adds a second example root of the module at moduleDir with its own pin and lock.
func (p *pinTree) addRoot(name, version string, start int) {
	p.write(moduleDir+"/examples/"+name+"/versions.tf", pinTF("= "+version))
	p.write(moduleDir+"/examples/"+name+"/"+LockName, lockFor(version, start))
}

func TestModuleBoundIsComparedWithTheHighestPinOfItsOwnRoots(t *testing.T) {
	// 2.9.1 sorts after 2.10.0 as text but before it as a version: the numeric comparison must win,
	// whichever of the two roots is walked first.
	for _, name := range []string{"aaa", "zzz"} {
		t.Run(name, func(t *testing.T) {
			tree := newPinTree(t)
			tree.addRoot(name, pinHigh, 201)
			tree.write(moduleDir+"/versions.tf", pinTF(">= 2.0.0, <= "+pinHigh))
			tree.assertClean()
			tree.write(moduleDir+"/versions.tf", pinTF(">= 2.0.0, <= 2.11.0"))
			tree.assertViolation("upper bound 2.11.0 exceeds the root pin " + pinHigh)
		})
	}
}

func TestModuleIgnoresRootsOfOtherModules(t *testing.T) {
	tree := newPinTree(t)
	tree.write("other/versions.tf", pinTF(">= 2.0.0, <= "+pinHigh))
	tree.write("other/examples/basic/versions.tf", pinTF("= "+pinHigh))
	tree.write("other/examples/basic/"+LockName, lockFor(pinHigh, 201))
	tree.assertClean()
	tree.write(moduleDir+"/versions.tf", pinTF(">= 2.0.0, <= "+pinHigh))
	tree.assertViolation(moduleDir + ": provider hashicorp/local upper bound " + pinHigh + " exceeds the root pin " + pinVersion)
}

func TestModuleWithoutAnyConsumingRootFails(t *testing.T) {
	tree := newPinTree(t)
	tree.write("lonely/versions.tf", pinTF(">= 2.0.0, <= "+pinVersion))
	tree.assertViolation("lonely: no example root consumes this module")
}

func TestExamplesDirectoryWithoutAModuleAboveItIsNotARoot(t *testing.T) {
	tree := newPinTree(t)
	tree.write("examples/basic/versions.tf", pinTF("= "+pinVersion))
	tree.assertViolation("examples/basic: no example root consumes this module")
}

func TestNestedModuleIsConsumedByTheRootsOfItsAncestorModule(t *testing.T) {
	tree := newPinTree(t)
	tree.write(moduleDir+"/modules/inner/versions.tf", pinTF(">= 2.0.0, <= "+pinVersion))
	tree.assertClean()
	tree.write(moduleDir+"/modules/inner/versions.tf", pinTF(">= 2.0.0, <= "+pinLate))
	tree.assertViolation(moduleDir + "/modules/inner: provider hashicorp/local upper bound " + pinLate + " exceeds the root pin " + pinVersion)
}

func TestExcludedFixtureIsNotScannedButNeighboursAre(t *testing.T) {
	tree := newPinTree(t)
	tree.write("tests/opa/test-fixture/bad/versions.tf", pinTF(">= 1"))
	tree.write("tests/opa/test-fixture/bad/examples/one/versions.tf", pinTF("~> 1"))
	tree.assertClean()
	tree.write("tests/opa/test-fixture-other/versions.tf", pinTF(">= 1"))
	tree.assertViolation("tests/opa/test-fixture-other: no example root consumes this module")
}

func TestCachesAreSkippedButBuildDirectoryNamesAreScanned(t *testing.T) {
	tree := newPinTree(t)
	tree.write(rootDir+"/.terraform/modules/dep/main.tf", pinTF(">= 1"))
	tree.write("docs/notes.md", "none")
	tree.assertClean()
	for _, name := range []string{"bin", "tmp", "vendor"} {
		tree.write(moduleDir+"/examples/"+name+"/versions.tf", pinTF(">= 1.0"))
		tree.assertViolation(moduleDir + "/examples/" + name + ": provider hashicorp/local constraint \">= 1.0\" is not an exact")
		tree.assertViolation(moduleDir + "/examples/" + name + ": missing " + LockName)
		if err := os.RemoveAll(filepath.Join(tree.root, moduleDir, "examples", name)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSymlinkedDirectoriesAreNotFollowed(t *testing.T) {
	tree := newPinTree(t)
	outside := t.TempDir()
	writeTreeFile(t, filepath.Join(outside, "versions.tf"), pinTF(">= 1"))
	if err := os.Symlink(outside, filepath.Join(tree.root, rootDir, "linked")); err != nil {
		t.Fatal(err)
	}
	tree.assertClean()
}

func TestExampleVersionsFileSymlinkedToTheModuleIsReadThroughAndFlagged(t *testing.T) {
	tree := newPinTree(t)
	link := filepath.Join(tree.root, rootDir, "versions.tf")
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../versions.tf", link); err != nil {
		t.Fatal(err)
	}
	tree.assertViolation(rootDir + ": provider hashicorp/local constraint \">= 2.0.0, <= " + pinVersion + "\" is not an exact '= X.Y.Z' pin")
}

func TestRegistryHostInSourceDoesNotChangeTheAddress(t *testing.T) {
	tree := newPinTree(t)
	tree.write(rootDir+"/versions.tf", "terraform {\n  required_providers {\n    local = {\n      source  = \"registry.terraform.io/hashicorp/local\"\n      version = \"= "+pinVersion+"\"\n    }\n  }\n}\n")
	tree.assertClean()
}

func TestDirectoryNamesWithGlobCharactersAreScanned(t *testing.T) {
	for _, name := range []string{"a[b]", "x*y", "q?"} {
		t.Run(name, func(t *testing.T) {
			tree := newPinTree(t)
			tree.write(moduleDir+"/examples/"+name+"/versions.tf", pinTF(">= 1.0"))
			tree.assertViolation(moduleDir + "/examples/" + name + ": provider hashicorp/local constraint \">= 1.0\" is not an exact")
			tree.assertViolation(moduleDir + "/examples/" + name + ": missing " + LockName)
		})
	}
}

func TestRootWhoseOwnPathHasGlobCharactersIsStillScanned(t *testing.T) {
	tree := newPinTree(t)
	bracketed := filepath.Join(t.TempDir(), "repo[1]")
	if err := os.Rename(tree.root, bracketed); err != nil {
		t.Fatal(err)
	}
	tree.root = bracketed
	tree.table = filepath.Join(bracketed, "scripts", "provider-pin-check", pinTableName)
	tree.write(rootDir+"/versions.tf", pinTF("~> 2.0"))
	tree.assertViolation(rootDir + ": provider hashicorp/local constraint \"~> 2.0\" is not an exact")
}

func TestTfJsonFilesAreAnError(t *testing.T) {
	tree := newPinTree(t)
	tree.write(rootDir+"/main.tf.json", "{}")
	tree.assertCheckError(".tf.json files are not supported")
}

func TestNoExampleRootsIsAnError(t *testing.T) {
	tree := newPinTree(t)
	if err := os.RemoveAll(filepath.Join(tree.root, moduleDir, "examples")); err != nil {
		t.Fatal(err)
	}
	tree.assertCheckError("no example roots")
}

func TestUsedButUndeclaredProvidersAreFlagged(t *testing.T) {
	cases := map[string]struct{ dir, content, fragment string }{
		"root resource":   {rootDir, "resource \"random_id\" \"x\" {\n  byte_length = 4\n}\n", rootDir + ": provider \"random\" is used but not declared"},
		"root data":       {rootDir, "data \"archive_file\" \"x\" {\n  type = \"zip\"\n}\n", rootDir + ": provider \"archive\" is used but not declared"},
		"root provider":   {rootDir, "provider \"time\" {}\n", rootDir + ": provider \"time\" is used but not declared"},
		"module resource": {moduleDir, "resource \"random_id\" \"x\" {\n  byte_length = 4\n}\n", moduleDir + ": provider \"random\" is used but not declared"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tree := newPinTree(t)
			tree.write(tc.dir+"/main.tf", tc.content)
			tree.assertViolation(tc.fragment)
		})
	}
}

func TestDeclaredAndBuiltinProvidersAreNotFlagged(t *testing.T) {
	tree := newPinTree(t)
	tree.write(rootDir+"/main.tf", "resource \"local_file\" \"x\" {}\ndata \"terraform_remote_state\" \"s\" {}\nresource \"terraform_data\" \"d\" {}\n# resource \"random_id\" \"c\" {}\n")
	tree.assertClean()
}

func TestVersionComparisonIsNumericForAnyComponentWidth(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		less bool
	}{{"5.45.2", "5.100.0", true}, {"1.0.0", "100000000.0.0", true}, {"100000000.0.0", "99999999.9.9", false}, {"1.02.0", "1.2.0", false}, {"1.2.0", "1.02.0", false}} {
		if versionLess(tc.a, tc.b) != tc.less {
			t.Fatalf("versionLess(%s, %s) != %v", tc.a, tc.b, tc.less)
		}
	}
}

func TestOverlongVersionComponentsAreNotBounds(t *testing.T) {
	tree := newPinTree(t)
	tree.write(moduleDir+"/versions.tf", pinTF(">= 2.0.0, <= 99999999999.0.0"))
	tree.assertViolation("has no '<= X.Y.Z' upper bound")
}

func TestRefreshRejectsASHA256SUMSBodyThatIsNotChecksums(t *testing.T) {
	tree := newPinTree(t)
	inner := fakeRegistry(new([]string))
	err := Refresh(tree.root, tree.table, func(url string) ([]byte, error) {
		if strings.Contains(url, "registry.terraform.io") {
			return inner(url)
		}
		return []byte("<html>  not a checksum file\n"), nil
	})
	if err == nil || !strings.Contains(err.Error(), "is not a SHA-256 digest") {
		t.Fatalf("unexpected error %v", err)
	}
}

func TestRequiredPlatformsAreTheSpecifiedFour(t *testing.T) {
	if strings.Join(RequiredPlatforms, ",") != strings.Join(requiredPlatformsLiteral, ",") {
		t.Fatalf("RequiredPlatforms = %v, want %v", RequiredPlatforms, requiredPlatformsLiteral)
	}
}

func TestRefreshRecordsThePublishTimeOfTheRequestedVersionOnly(t *testing.T) {
	tree := newPinTree(t)
	writeTreeFile(t, tree.table, `{"cutoff": "2026-12-05T00:00:00Z", "providers": {}}`)
	if err := Refresh(tree.root, tree.table, fakeRegistry(new([]string))); err != nil {
		t.Fatal(err)
	}
	table, _, err := LoadTable(tree.table)
	if err != nil {
		t.Fatal(err)
	}
	if got := table.Providers[pinAddress][pinVersion].PublishedAt; got != "2026-09-10T15:54:56Z" {
		t.Fatalf("published_at %q, want the provider-versions entry of %s", got, pinVersion)
	}
	if len(table.Providers[pinAddress]) != 1 {
		t.Fatalf("only the locked version belongs in the table, got %v", table.Providers[pinAddress])
	}
}

func TestCommentAndStringHandlingInTheParser(t *testing.T) {
	cases := map[string]string{
		"// comment inside the block":      "terraform {\n  required_providers {\n    local = {\n      source  = \"hashicorp/local\"\n      version = \">= 2.0\"\n      // version = \"= " + pinVersion + "\"\n    }\n  }\n}\n",
		"hash inside a string literal":     "terraform {\n  required_providers {\n    local = {\n      source  = \"hashicorp/local\"\n      version = \">= 2.0 # not a comment\"\n    }\n  }\n}\n",
		"slashes inside a string literal":  "terraform {\n  required_providers {\n    local = {\n      source  = \"hashicorp/local\"\n      version = \">= 2.0 // not a comment\"\n    }\n  }\n}\n",
		"escaped quote inside the block":   "terraform {\n  required_providers {\n    local = {\n      source  = \"hashicorp/local\"\n      description = \"a \\\" b\"\n      version = \">= 2.0\"\n    }\n  }\n}\n",
		"brace inside a string literal":    "terraform {\n  required_providers {\n    local = {\n      source  = \"hashicorp/local\"\n      description = \"} {\"\n      version = \">= 2.0\"\n    }\n  }\n}\n",
		"block comment before the version": "terraform {\n  required_providers {\n    local = {\n      source  = \"hashicorp/local\"\n      /* version = \"= " + pinVersion + "\" */\n      version = \">= 2.0\"\n    }\n  }\n}\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			tree := newPinTree(t)
			tree.write(rootDir+"/versions.tf", content)
			tree.assertViolation(rootDir + ": provider hashicorp/local constraint")
		})
	}
}

func TestEverySkipDirectoryNameIsSkipped(t *testing.T) {
	for _, name := range []string{".git", ".terraform", ".terragrunt-cache", "node_modules", ".packages", ".repo"} {
		t.Run(name, func(t *testing.T) {
			tree := newPinTree(t)
			tree.write(rootDir+"/"+name+"/dep/main.tf", pinTF(">= 1"))
			tree.write(moduleDir+"/"+name+"/dep/main.tf", pinTF(">= 1"))
			tree.assertClean()
		})
	}
}

func TestExcludedPathItselfAndBareExamplesDirectory(t *testing.T) {
	tree := newPinTree(t)
	tree.write("tests/opa/test-fixture/versions.tf", pinTF(">= 1"))
	tree.assertClean()
	tree.write(moduleDir+"/examples/versions.tf", pinTF(">= 1"))
	tree.assertViolation(moduleDir + "/examples: ")
	tree.assertNoViolation(moduleDir + "/examples: provider hashicorp/local constraint \">= 1\" is not an exact")
}

func TestProviderEntryWithoutSourceDefaultsToTheHashicorpNamespace(t *testing.T) {
	tree := newPinTree(t)
	tree.write(rootDir+"/versions.tf", "terraform {\n  required_providers {\n    local = {\n      version = \">= 2.0\"\n    }\n  }\n}\n")
	tree.assertViolation("provider hashicorp/local constraint \">= 2.0\" is not an exact")
}

func TestLockEntryForAProviderTheRootDoesNotPinIsFlagged(t *testing.T) {
	tree := newPinTree(t)
	table := pinTable()
	table.Providers["hashicorp/random"] = map[string]Entry{"3.0.0": pinEntry("2026-01-01T00:00:00Z", "3.0.0", 301)}
	tree.writeTable(table)
	tree.write(rootDir+"/"+LockName, lockFor(pinVersion, 1)+"provider \"registry.terraform.io/hashicorp/random\" {\n  version = \"3.0.0\"\n  hashes = []\n}\n")
	tree.assertViolation("lock hashicorp/random 3.0.0 is not pinned in the root")
}

func TestRefreshRejectsAnInvalidLockAddressOrVersion(t *testing.T) {
	for name, content := range map[string]string{
		"address": "provider \"registry.terraform.io/Bad/Name\" {\n  version = \"1.0.0\"\n}\n",
		"version": "provider \"registry.terraform.io/hashicorp/local\" {\n  version = \"1.0.0-beta\"\n}\n",
	} {
		t.Run(name, func(t *testing.T) {
			tree := newPinTree(t)
			tree.write(rootDir+"/"+LockName, content)
			err := Refresh(tree.root, tree.table, fakeRegistry(new([]string)))
			if err == nil || !strings.Contains(err.Error(), "is not a registry address and X.Y.Z version") {
				t.Fatalf("unexpected error %v", err)
			}
		})
	}
}

func TestRefreshReportsTheMalformedLockItself(t *testing.T) {
	tree := newPinTree(t)
	tree.write(rootDir+"/"+LockName, "provider \"foo\" {\n  version = \"1.0.0\"\n}\n")
	err := Refresh(tree.root, tree.table, fakeRegistry(new([]string)))
	if err == nil || !strings.Contains(err.Error(), "is not a provider address") || !strings.Contains(err.Error(), LockName) {
		t.Fatalf("unexpected error %v", err)
	}
}

func TestTableErrors(t *testing.T) {
	sum := strings.Repeat("a", 64)
	cases := map[string]struct{ content, fragment string }{
		"not json":        {"{", "cannot parse checksum table"},
		"no timezone":     {`{"cutoff": "2026-12-05T00:00:00", "providers": {}}`, "RFC 3339 cutoff"},
		"no providers":    {`{"cutoff": "2026-12-05T00:00:00Z"}`, "needs a providers map"},
		"no published_at": {`{"cutoff": "2026-12-05T00:00:00Z", "providers": {"hashicorp/local": {"2.9.1": {"sha256sums": {"a.zip": "` + sum + `"}}}}}`, "RFC 3339 published_at"},
		"no sha256sums":   {`{"cutoff": "2026-12-05T00:00:00Z", "providers": {"hashicorp/local": {"2.9.1": {"published_at": "2026-09-10T15:54:56Z"}}}}`, "has no sha256sums"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tree := newPinTree(t)
			tree.write("scripts/provider-pin-check/"+pinTableName, tc.content)
			tree.assertCheckError(tc.fragment)
		})
	}
	t.Run("missing file", func(t *testing.T) {
		tree := newPinTree(t)
		if err := os.Remove(tree.table); err != nil {
			t.Fatal(err)
		}
		tree.assertCheckError("cannot read checksum table")
	})
}

func TestUnterminatedBlocksAreErrors(t *testing.T) {
	for name, content := range map[string]string{
		"block":  "terraform {\n  required_providers {\n    local = {\n      source = \"hashicorp/local\"\n",
		"string": "terraform {\n  required_providers {\n    local = \"unterminated\n  }\n}\n",
	} {
		t.Run(name, func(t *testing.T) {
			tree := newPinTree(t)
			tree.write(moduleDir+"/versions.tf", content)
			tree.assertCheckError("unterminated")
		})
	}
}

func TestMalformedLockEntryIsAnError(t *testing.T) {
	cases := map[string]struct{ content, fragment string }{
		"one-part address": {"provider \"foo\" {\n  version = \"1.0.0\"\n}\n", "is not a provider address"},
		"no version":       {"provider \"registry.terraform.io/hashicorp/local\" {\n  hashes = []\n}\n", "has no version"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tree := newPinTree(t)
			tree.write(rootDir+"/"+LockName, tc.content)
			tree.assertCheckError(tc.fragment)
			tree.assertCheckError(LockName)
			if err := Refresh(tree.root, tree.table, fakeRegistry(new([]string))); err == nil {
				t.Fatal("Refresh accepted a malformed lock")
			}
		})
	}
}

// fakeRegistry answers the registry and SHA256SUMS URLs the refresh asks for.
func fakeRegistry(requested *[]string) Fetcher {
	return func(url string) ([]byte, error) {
		*requested = append(*requested, url)
		if strings.Contains(url, "registry.terraform.io") {
			// Decoys come first: an item of another type for the requested version, and another version.
			item := func(kind, version, at string) map[string]any {
				return map[string]any{"type": kind, "attributes": map[string]string{"version": version, "published-at": at}}
			}
			body := map[string]any{"included": []map[string]any{
				item("provider-docs", pinVersion, "2030-01-01T00:00:00Z"),
				item("provider-versions", "0.0.1", "2001-01-01T00:00:00Z"),
				item("provider-versions", pinVersion, "2026-09-10T15:54:56Z"),
				item("provider-versions", pinLate, "2026-12-06T10:00:00Z"),
			}}
			return json.Marshal(body)
		}
		var lines []string
		for filename, digest := range pinZips(pinVersion, 1) {
			lines = append(lines, digest+"  "+filename)
		}
		return []byte(strings.Join(lines, "\n") + "\n"), nil
	}
}

func TestRefreshRebuildsTheTableFromLocks(t *testing.T) {
	tree := newPinTree(t)
	writeTreeFile(t, tree.table, `{"cutoff": "2026-12-05T00:00:00Z", "providers": {}}`)
	var requested []string
	if err := Refresh(tree.root, tree.table, fakeRegistry(&requested)); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(tree.table)
	if err != nil {
		t.Fatal(err)
	}
	var table Table
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	if table.Cutoff != pinCutoff {
		t.Fatalf("cutoff %q, want %q", table.Cutoff, pinCutoff)
	}
	if len(table.Providers[pinAddress]) != 1 {
		t.Fatalf("expected one version, got %v", table.Providers[pinAddress])
	}
	entry := table.Providers[pinAddress][pinVersion]
	if entry.PublishedAt != "2026-09-10T15:54:56Z" {
		t.Fatalf("published_at %q", entry.PublishedAt)
	}
	if entry.SHA256SumsURL != "https://releases.hashicorp.com/terraform-provider-local/2.9.1/terraform-provider-local_2.9.1_SHA256SUMS" {
		t.Fatalf("sha256sums_url %q", entry.SHA256SumsURL)
	}
	for filename, digest := range pinZips(pinVersion, 1) {
		if entry.SHA256Sums[filename] != digest {
			t.Fatalf("sha256sums[%s] = %q, want %q", filename, entry.SHA256Sums[filename], digest)
		}
	}
	tree.assertClean()
}

func TestRefreshErrors(t *testing.T) {
	t.Run("no lock files", func(t *testing.T) {
		root := t.TempDir()
		table := filepath.Join(root, pinTableName)
		writeTreeFile(t, table, `{"cutoff": "2026-12-05T00:00:00Z", "providers": {}}`)
		err := Refresh(root, table, func(string) ([]byte, error) { return nil, nil })
		if err == nil || !strings.Contains(err.Error(), "nothing to refresh") {
			t.Fatalf("unexpected error %v", err)
		}
	})
	t.Run("registry does not list the version", func(t *testing.T) {
		tree := newPinTree(t)
		err := Refresh(tree.root, tree.table, func(string) ([]byte, error) { return []byte(`{"included": []}`), nil })
		if err == nil || !strings.Contains(err.Error(), "registry does not list hashicorp/local 2.9.1") {
			t.Fatalf("unexpected error %v", err)
		}
	})
	t.Run("empty SHA256SUMS", func(t *testing.T) {
		tree := newPinTree(t)
		inner := fakeRegistry(new([]string))
		err := Refresh(tree.root, tree.table, func(url string) ([]byte, error) {
			if strings.Contains(url, "registry.terraform.io") {
				return inner(url)
			}
			return []byte("\n"), nil
		})
		if err == nil || !strings.Contains(err.Error(), "lists no files") {
			t.Fatalf("unexpected error %v", err)
		}
	})
	t.Run("a failed refresh leaves the table untouched", func(t *testing.T) {
		tree := newPinTree(t)
		before, err := os.ReadFile(tree.table)
		if err != nil {
			t.Fatal(err)
		}
		if err := Refresh(tree.root, tree.table, func(string) ([]byte, error) { return nil, fmt.Errorf("boom") }); err == nil || !strings.Contains(err.Error(), "boom") {
			t.Fatalf("unexpected error %v", err)
		}
		after, err := os.ReadFile(tree.table)
		if err != nil {
			t.Fatal(err)
		}
		if string(before) != string(after) {
			t.Fatal("table changed although the refresh failed")
		}
	})
}

func TestRefreshWritesTheTableAtomically(t *testing.T) {
	tree := newPinTree(t)
	var requested []string
	if err := Refresh(tree.root, tree.table, fakeRegistry(&requested)); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Dir(tree.table))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("no staging file may remain beside the table, found %d entries", len(entries))
	}
	info, err := os.Stat(tree.table)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("table mode %v, want 0644", info.Mode().Perm())
	}
}

func TestSHA256SumsURLs(t *testing.T) {
	if got := SHA256SumsURL("hashicorp/aws", "6.75.0"); got != "https://releases.hashicorp.com/terraform-provider-aws/6.75.0/terraform-provider-aws_6.75.0_SHA256SUMS" {
		t.Fatalf("hashicorp URL %q", got)
	}
	if got := SHA256SumsURL("integrations/github", "6.0.0"); got != "https://github.com/integrations/terraform-provider-github/releases/download/v6.0.0/terraform-provider-github_6.0.0_SHA256SUMS" {
		t.Fatalf("third-party URL %q", got)
	}
}

func TestHTTPSFetcherRefusesPlainHTTPAndClosedPorts(t *testing.T) {
	if _, err := HTTPSFetcher(time.Second)("http://127.0.0.1:1/x"); err == nil || !strings.Contains(err.Error(), "refusing non-HTTPS URL") {
		t.Fatalf("unexpected error %v", err)
	}
	if _, err := HTTPSFetcher(time.Second)("https://127.0.0.1:1/x"); err == nil || !strings.Contains(err.Error(), "failed") {
		t.Fatalf("unexpected error %v", err)
	}
}

func TestHTTPSFetcherRejectsOversizedBodiesEndlessRedirectsAndHTTPErrors(t *testing.T) {
	var self string
	var loopHits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/loop" {
			loopHits.Add(1)
		}
		switch r.URL.Path {
		case "/big":
			_, _ = w.Write(make([]byte, maxBodyBytes+1))
		case "/ok":
			_, _ = w.Write([]byte("fine"))
		case "/exact":
			_, _ = w.Write(make([]byte, maxBodyBytes))
		case "/to-http":
			http.Redirect(w, r, "http://127.0.0.1:1/x", http.StatusFound)
		case "/missing":
			http.NotFound(w, r)
		default:
			http.Redirect(w, r, self+r.URL.Path, http.StatusFound)
		}
	}))
	defer server.Close()
	self = server.URL
	fetch := HTTPSFetcherWithClient(server.Client())
	if body, err := fetch(server.URL + "/ok"); err != nil || string(body) != "fine" {
		t.Fatalf("ok fetch: %q, %v", body, err)
	}
	if body, err := fetch(server.URL + "/exact"); err != nil || len(body) != maxBodyBytes {
		t.Fatalf("a body of exactly maxBodyBytes must be accepted: %d bytes, %v", len(body), err)
	}
	defer func() {
		if hits := loopHits.Load(); hits != 10 {
			t.Errorf("the redirect loop was followed %d times, want the cap of 10", hits)
		}
	}()
	for path, fragment := range map[string]string{"/big": "body exceeds", "/loop": "stopped after", "/missing": "HTTP 404", "/to-http": "refusing redirect to non-HTTPS URL"} {
		if _, err := fetch(server.URL + path); err == nil || !strings.Contains(err.Error(), fragment) {
			t.Fatalf("%s: unexpected error %v", path, err)
		}
	}
}

func TestVersionLess(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		less bool
	}{{"2.9.1", "2.10.0", true}, {"2.10.0", "2.9.1", false}, {"5.45.2", "5.100.0", true}, {"1.0.0", "1.0.0", false}, {"1.0.0", "1.0.1", true}} {
		if versionLess(tc.a, tc.b) != tc.less {
			t.Fatalf("versionLess(%s, %s) != %v", tc.a, tc.b, tc.less)
		}
	}
}

func runCLI(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestCLIExitsZeroOnACompliantTree(t *testing.T) {
	tree := newPinTree(t)
	if code, out, errOut := runCLI("-root", tree.root); code != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestCLIExitsNonZeroAndNamesTheViolation(t *testing.T) {
	tree := newPinTree(t)
	tree.write(rootDir+"/versions.tf", pinTF("~> 2.0"))
	code, _, errOut := runCLI("-root", tree.root)
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(errOut, "ERROR: "+rootDir+": provider hashicorp/local constraint \"~> 2.0\" is not an exact") {
		t.Fatalf("stderr %q", errOut)
	}
}

func TestCLIRejectsBadArguments(t *testing.T) {
	tree := newPinTree(t)
	cases := map[string]struct {
		args     []string
		code     int
		fragment string
	}{
		"non-positive timeout": {[]string{"-root", tree.root, "-refresh", "-timeout", "0s"}, 1, "-timeout must be positive"},
		"stray argument":       {[]string{"-root", tree.root, "extra"}, 1, "unexpected arguments"},
		"unknown flag":         {[]string{"-nope"}, 2, "flag provided but not defined"},
		"missing table":        {[]string{"-root", tree.root, "-table", filepath.Join(tree.root, "missing.json")}, 1, "cannot read checksum table"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			code, _, errOut := runCLI(tc.args...)
			if code != tc.code || !strings.Contains(errOut, tc.fragment) {
				t.Fatalf("exit %d (want %d), stderr %q (want %q)", code, tc.code, errOut, tc.fragment)
			}
		})
	}
}

// TestRepositoryTree holds the real repository to the policy.
func TestRepositoryTree(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	violations, err := Check(root, filepath.Join(root, defaultTable))
	if err != nil {
		t.Fatal(err)
	}
	if len(violations) != 0 {
		t.Fatalf("the repository violates the provider pin policy:\n%s", strings.Join(violations, "\n"))
	}
	dirs, err := walkDirs(root)
	if err != nil {
		t.Fatal(err)
	}
	roots := 0
	for _, dir := range dirs {
		rel, err := filepath.Rel(root, dir)
		if err != nil {
			t.Fatal(err)
		}
		hasTF, err := hasTerraformFiles(dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, isRoot := rootModule(filepath.ToSlash(rel)); isRoot && hasTF {
			roots++
			if _, err := os.Stat(filepath.Join(dir, LockName)); err != nil {
				t.Errorf("root %s has no committed lock file: %v", rel, err)
			}
		}
	}
	locks := 0
	for _, dir := range dirs {
		if _, err := os.Stat(filepath.Join(dir, LockName)); err == nil {
			locks++
		}
	}
	if roots == 0 || locks != roots {
		t.Fatalf("found %d example roots and %d lock files; every root needs exactly one and no other directory may hold one", roots, locks)
	}
	for _, prefix := range excludedPrefixes {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(prefix))); err != nil {
			t.Errorf("excluded path %s no longer exists; remove it from excludedPrefixes: %v", prefix, err)
		}
	}
}
