// Command provider-pin-check enforces the Terraform provider pin policy for this repository offline,
// or rebuilds the checksum table from the lock files with -refresh (online).
//
// Policy (HCSEC-2026-64, owner decision 2026-12-11): every Terraform provider the repository
// initialises is pinned to a version published before the cutoff recorded in the checksum table,
// until the owner lifts the pin.
//
// A root is an example directory: <module>/examples/<name>. Every other directory with .tf files is
// a reusable module consumed by the roots below its own examples/ directory (a nested module is
// consumed by the roots of its nearest ancestor module). The directories in excludedPrefixes hold
// deliberately non-compliant fixtures that the OPA policy tests read as text; they are never
// initialised and are not scanned.
//
// Check runs offline against a committed table of the official SHA256SUMS entries (and registry
// publish times) of every pinned provider version. It reports a violation when:
//
//   - a required_providers entry in a root is not an exact "= X.Y.Z" pin;
//   - a module provider constraint has no "<= X.Y.Z" upper bound, the bound exceeds the highest pin of
//     the roots that consume the module, the module declares no provider constraint, no root consumes
//     it, or none of its roots pins that provider;
//   - a root has no .terraform.lock.hcl;
//   - a lock file records a version the table does not list, one published on or after the cutoff, or
//     one that differs from the root's exact pin;
//   - a zh: hash in a lock file is absent from the official checksums for that version, the lock lacks
//     zh: hashes for linux_amd64, linux_arm64, darwin_arm64 and darwin_amd64, or it carries fewer than
//     four h1: hashes (h1: values are counted, not verified: the table holds no h1: data).
//
// Usage (from this directory, which is its own Go module like the other scripts; make provider-pin-check
// and make provider-pin-refresh run these from the repository root):
//
//	go run . -root ../..          # offline check
//	go run . -root ../.. -refresh # online: rebuild provider-checksums.json from the lock files
//
// -refresh reads the cutoff from the existing table, so the table must exist.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// LockName is the dependency lock file Terraform writes next to a root.
const LockName = ".terraform.lock.hcl"

// MinH1Hashes is the number of h1: hashes a lock must carry (one per required platform).
const MinH1Hashes = 4

var (
	// RequiredPlatforms are the platforms every lock must carry a zh: hash for.
	RequiredPlatforms = []string{"linux_amd64", "linux_arm64", "darwin_arm64", "darwin_amd64"}
	// excludedPrefixes are repository-relative directories that are never scanned.
	excludedPrefixes = []string{"tests/opa/test-fixture"}
	// skipDirs are VCS metadata and tool caches; any other directory name is scanned.
	skipDirs = map[string]bool{".git": true, ".terraform": true, ".terragrunt-cache": true, "node_modules": true, ".packages": true, ".repo": true}

	exactPin     = regexp.MustCompile(`^=\s*(\d{1,9}\.\d{1,9}\.\d{1,9})$`)
	upperBound   = regexp.MustCompile(`<=\s*(\d{1,9}\.\d{1,9}\.\d{1,9})`)
	lockBlock    = regexp.MustCompile(`(?ms)^provider\s+"([^"]+)"\s*\{(.*?)^\}`)
	lockVersion  = regexp.MustCompile(`(?m)^\s*version\s*=\s*"([^"]+)"`)
	lockHash     = regexp.MustCompile(`"((?:h1|zh):[^"]+)"`)
	addrFormat   = regexp.MustCompile(`^[a-z0-9-]+/[a-z0-9-]+$`)
	sha256Format = regexp.MustCompile(`^[0-9a-f]{64}$`)
	verFormat    = regexp.MustCompile(`^\d{1,9}\.\d{1,9}\.\d{1,9}$`)
)

// Entry is the table record of one provider version.
type Entry struct {
	PublishedAt   string            `json:"published_at"`
	SHA256SumsURL string            `json:"sha256sums_url"`
	SHA256Sums    map[string]string `json:"sha256sums"`

	// published is PublishedAt parsed by LoadTable.
	published time.Time
}

// Table is the committed record of official checksums and publish times.
type Table struct {
	Cutoff    string                      `json:"cutoff"`
	Providers map[string]map[string]Entry `json:"providers"`
}

// LoadTable reads and validates the checksum table, returning the table and its parsed cutoff.
func LoadTable(path string) (Table, time.Time, error) {
	var table Table
	raw, err := os.ReadFile(path)
	if err != nil {
		return table, time.Time{}, fmt.Errorf("cannot read checksum table %s: %w", path, err)
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		return table, time.Time{}, fmt.Errorf("cannot parse checksum table %s: %w", path, err)
	}
	cutoff, err := time.Parse(time.RFC3339, table.Cutoff)
	if err != nil {
		return table, time.Time{}, fmt.Errorf("checksum table %s needs an RFC 3339 cutoff with a timezone: %w", path, err)
	}
	if table.Providers == nil {
		return table, time.Time{}, fmt.Errorf("checksum table %s needs a providers map", path)
	}
	for address, versions := range table.Providers {
		for version, entry := range versions {
			published, err := time.Parse(time.RFC3339, entry.PublishedAt)
			if err != nil {
				return table, time.Time{}, fmt.Errorf("checksum table %s: %s %s needs an RFC 3339 published_at: %w", path, address, version, err)
			}
			entry.published = published
			table.Providers[address][version] = entry
			if len(entry.SHA256Sums) == 0 {
				return table, time.Time{}, fmt.Errorf("checksum table %s: %s %s has no sha256sums", path, address, version)
			}
		}
	}
	return table, cutoff, nil
}

// versionLess reports whether dotted numeric version a sorts before b; both match verFormat. Components
// are compared as numbers without parsing them: leading zeros are dropped, then the shorter digit string
// is the smaller number, and equal lengths compare as text.
func versionLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		x, y := strings.TrimLeft(pa[i], "0"), strings.TrimLeft(pb[i], "0")
		if len(x) != len(y) {
			return len(x) < len(y)
		}
		if x != y {
			return x < y
		}
	}
	return len(pa) < len(pb)
}

func isExcluded(rel string) bool {
	rel = filepath.ToSlash(rel)
	for _, prefix := range excludedPrefixes {
		if rel == prefix || strings.HasPrefix(rel, prefix+"/") {
			return true
		}
	}
	return false
}

// walkDirs returns every scanned directory under root, skipping tool caches, VCS metadata and excludedPrefixes.
func walkDirs(root string) ([]string, error) {
	var dirs []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		if path != root {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			rel, relErr := filepath.Rel(root, path)
			if relErr != nil {
				return relErr
			}
			if isExcluded(rel) {
				return filepath.SkipDir
			}
		}
		dirs = append(dirs, path)
		return nil
	})
	sort.Strings(dirs)
	return dirs, err
}

// tfFiles lists the .tf files of a directory without interpreting the directory name as a glob pattern, so
// a name containing [, ], * or ? is scanned like any other. A .tf.json file is an error: the parser reads
// HCL only, and a directory it cannot read must not pass silently.
func tfFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasSuffix(name, ".tf.json") {
			return nil, fmt.Errorf("%s: .tf.json files are not supported by the provider pin guard", filepath.Join(dir, name))
		}
		if strings.HasSuffix(name, ".tf") && !entry.IsDir() {
			files = append(files, filepath.Join(dir, name))
		}
	}
	sort.Strings(files)
	return files, nil
}

func hasTerraformFiles(dir string) (bool, error) {
	files, err := tfFiles(dir)
	return len(files) > 0, err
}

// rootModule returns the module directory a root belongs to (the path before its examples/ component)
// and whether rel is a root: <module>/examples/<name> with at least one directory before examples.
func rootModule(rel string) (string, bool) {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	for i := 1; i+1 < len(parts); i++ {
		if parts[i] == "examples" {
			return strings.Join(parts[:i], "/"), true
		}
	}
	return "", false
}

var (
	usedProvider  = regexp.MustCompile(`(?m)^\s*(?:resource|data)\s+"([a-z][a-z0-9]*)_[^"]*"\s+"`)
	providerBlock = regexp.MustCompile(`(?m)^\s*provider\s+"([a-z][a-z0-9]*)"`)
)

// builtinProviders are provider prefixes Terraform provides itself (terraform_data, terraform_remote_state).
var builtinProviders = map[string]bool{"terraform": true}

// declaration is what a directory's .tf files say about providers.
type declaration struct {
	// byAddress maps each declared provider address to its requirement.
	byAddress map[string]requirement
	// undeclared lists provider names used by a resource, data source or provider block that no
	// required_providers entry names: Terraform would install the newest version of each.
	undeclared []string
}

// declared parses every .tf file of a directory.
func declared(dir string) (declaration, error) {
	files, err := tfFiles(dir)
	if err != nil {
		return declaration{}, err
	}
	out := declaration{byAddress: map[string]requirement{}}
	names := map[string]bool{}
	used := map[string]bool{}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			return declaration{}, err
		}
		text := stripComments(string(raw))
		providers, err := parseRequiredProviders(text)
		if err != nil {
			return declaration{}, fmt.Errorf("%s: %w", file, err)
		}
		for name, req := range providers {
			out.byAddress[providerAddress(name, req.Source)] = req
			names[name] = true
		}
		for _, match := range usedProvider.FindAllStringSubmatch(text, -1) {
			used[match[1]] = true
		}
		for _, match := range providerBlock.FindAllStringSubmatch(text, -1) {
			used[match[1]] = true
		}
	}
	for name := range used {
		if !names[name] && !builtinProviders[name] {
			out.undeclared = append(out.undeclared, name)
		}
	}
	sort.Strings(out.undeclared)
	return out, nil
}

type lockEntry struct {
	version string
	hashes  []string
}

func parseLock(text string) (map[string]lockEntry, error) {
	entries := map[string]lockEntry{}
	for _, block := range lockBlock.FindAllStringSubmatch(text, -1) {
		parts := strings.Split(block[1], "/")
		if len(parts) < 2 {
			return nil, fmt.Errorf("lock entry %q is not a provider address (namespace/name)", block[1])
		}
		address := strings.Join(parts[len(parts)-2:], "/")
		version := lockVersion.FindStringSubmatch(block[2])
		if version == nil {
			return nil, fmt.Errorf("lock entry %q has no version", block[1])
		}
		var hashes []string
		for _, h := range lockHash.FindAllStringSubmatch(block[2], -1) {
			hashes = append(hashes, h[1])
		}
		entries[address] = lockEntry{version: version[1], hashes: hashes}
	}
	return entries, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Check returns every policy violation under root; an empty slice means the policy holds.
func Check(root, tablePath string) ([]string, error) {
	table, cutoff, err := LoadTable(tablePath)
	if err != nil {
		return nil, err
	}
	dirs, err := walkDirs(root)
	if err != nil {
		return nil, err
	}
	var violations []string
	// rootPins[module][address] is the highest exact pin among the roots of that module.
	rootPins := map[string]map[string]string{}
	var modules []string
	for _, dir := range dirs {
		hasTF, err := hasTerraformFiles(dir)
		if err != nil {
			return nil, err
		}
		if !hasTF {
			continue
		}
		rel, err := filepath.Rel(root, dir)
		if err != nil {
			return nil, err
		}
		rel = filepath.ToSlash(rel)
		module, isRoot := rootModule(rel)
		if !isRoot {
			modules = append(modules, rel)
			continue
		}
		decl, err := declared(dir)
		if err != nil {
			return nil, err
		}
		reqs := decl.byAddress
		for _, name := range decl.undeclared {
			violations = append(violations, fmt.Sprintf("%s: provider %q is used but not declared in required_providers, so it is neither pinned nor locked", rel, name))
		}
		pins := map[string]string{}
		if rootPins[module] == nil {
			rootPins[module] = map[string]string{}
		}
		for _, address := range sortedKeys(reqs) {
			req := reqs[address]
			match := exactPin.FindStringSubmatch(strings.TrimSpace(req.Version))
			if !req.HasVersion || match == nil {
				violations = append(violations, fmt.Sprintf("%s: provider %s constraint %q is not an exact '= X.Y.Z' pin", rel, address, req.Version))
				continue
			}
			pins[address] = match[1]
			if current, ok := rootPins[module][address]; !ok || versionLess(current, match[1]) {
				rootPins[module][address] = match[1]
			}
		}
		raw, err := os.ReadFile(filepath.Join(dir, LockName))
		if errors.Is(err, fs.ErrNotExist) {
			violations = append(violations, fmt.Sprintf("%s: missing %s", rel, LockName))
			continue
		}
		if err != nil {
			return nil, err
		}
		locked, err := parseLock(string(raw))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Join(rel, LockName), err)
		}
		violations = append(violations, checkLock(rel, locked, pins, cutoff, table)...)
	}
	if len(rootPins) == 0 {
		return nil, fmt.Errorf("no example roots (<module>/examples/<name> with .tf files) found under %s; the scan is not seeing the repository", root)
	}
	for _, rel := range modules {
		moduleViolations, err := checkModule(root, rel, rootPins)
		if err != nil {
			return nil, err
		}
		violations = append(violations, moduleViolations...)
	}
	return violations, nil
}

// consumingPins returns the highest pin per provider among the roots of the module at rel, or of its
// nearest ancestor module that has roots; ok is false when no ancestor has any.
func consumingPins(rel string, rootPins map[string]map[string]string) (map[string]string, string, bool) {
	for current := rel; current != "." && current != ""; current = filepath.ToSlash(filepath.Dir(current)) {
		if pins, ok := rootPins[current]; ok {
			return pins, current, true
		}
	}
	return nil, "", false
}

func checkModule(root, rel string, rootPins map[string]map[string]string) ([]string, error) {
	decl, err := declared(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		return nil, err
	}
	reqs := decl.byAddress
	var violations []string
	for _, name := range decl.undeclared {
		violations = append(violations, fmt.Sprintf("%s: provider %q is used but not declared in required_providers", rel, name))
	}
	if len(reqs) == 0 {
		violations = append(violations, fmt.Sprintf("%s: module declares no provider constraint (needs an upper bound '<= X.Y.Z')", rel))
	}
	pins, consumer, ok := consumingPins(rel, rootPins)
	if !ok {
		violations = append(violations, fmt.Sprintf("%s: no example root consumes this module, so its provider bounds cannot be checked", rel))
		return violations, nil
	}
	for _, address := range sortedKeys(reqs) {
		req := reqs[address]
		bound := upperBound.FindStringSubmatch(req.Version)
		switch {
		case bound == nil:
			violations = append(violations, fmt.Sprintf("%s: provider %s constraint %q has no '<= X.Y.Z' upper bound", rel, address, req.Version))
		case pins[address] == "":
			violations = append(violations, fmt.Sprintf("%s: provider %s has no exact pin in the roots of %s", rel, address, consumer))
		case versionLess(pins[address], bound[1]):
			violations = append(violations, fmt.Sprintf("%s: provider %s upper bound %s exceeds the root pin %s", rel, address, bound[1], pins[address]))
		}
	}
	return violations, nil
}

func checkLock(rel string, locked map[string]lockEntry, pins map[string]string, cutoff time.Time, table Table) []string {
	var violations []string
	for _, address := range sortedKeys(pins) {
		if _, ok := locked[address]; !ok {
			violations = append(violations, fmt.Sprintf("%s: lock file has no entry for %s (pinned %s)", rel, address, pins[address]))
		}
	}
	for _, address := range sortedKeys(locked) {
		entry := locked[address]
		where := fmt.Sprintf("%s: lock %s %s", rel, address, entry.version)
		if pin, ok := pins[address]; !ok {
			violations = append(violations, fmt.Sprintf("%s is not pinned in the root", where))
		} else if pin != entry.version {
			violations = append(violations, fmt.Sprintf("%s differs from the exact pin %s", where, pin))
		}
		record, ok := table.Providers[address][entry.version]
		if !ok {
			violations = append(violations, fmt.Sprintf("%s is not in the checksum table", where))
			continue
		}
		if !record.published.Before(cutoff) {
			violations = append(violations, fmt.Sprintf("%s was published %s, on or after the cutoff %s", where, record.PublishedAt, table.Cutoff))
		}
		official := map[string]bool{}
		for _, digest := range record.SHA256Sums {
			official[digest] = true
		}
		zh := map[string]bool{}
		h1 := 0
		for _, hash := range entry.hashes {
			switch {
			case strings.HasPrefix(hash, "zh:"):
				digest := strings.TrimPrefix(hash, "zh:")
				zh[digest] = true
				if !official[digest] {
					violations = append(violations, fmt.Sprintf("%s: zh:%s is not in the official SHA256SUMS", where, digest))
				}
			case strings.HasPrefix(hash, "h1:"):
				h1++
			}
		}
		for _, platform := range RequiredPlatforms {
			covered := false
			for filename, digest := range record.SHA256Sums {
				if strings.HasSuffix(filename, "_"+platform+".zip") && zh[digest] {
					covered = true
				}
			}
			if !covered {
				violations = append(violations, fmt.Sprintf("%s: no zh: hash for %s", where, platform))
			}
		}
		if h1 < MinH1Hashes {
			violations = append(violations, fmt.Sprintf("%s: fewer than %d h1: hashes", where, MinH1Hashes))
		}
	}
	return violations
}

var (
	entryStart = regexp.MustCompile(`([A-Za-z_][\w-]*)\s*=\s*([{"])`)
	attribute  = regexp.MustCompile(`(source|version)\s*=\s*"([^"]*)"`)
	headerExpr = regexp.MustCompile(`required_providers\s*\{`)
)

// requirement is one entry of a required_providers block.
type requirement struct {
	// Source is the declared source address, empty when the entry has none.
	Source string
	// Version is the declared version constraint, empty when the entry has none.
	Version string
	// HasVersion records whether a version constraint was declared at all.
	HasVersion bool
}

// stripComments removes #, // and /* */ comments while keeping string literals intact.
func stripComments(text string) string {
	var out strings.Builder
	inString := false
	for i := 0; i < len(text); i++ {
		ch := text[i]
		switch {
		case inString:
			out.WriteByte(ch)
			if ch == '\\' && i+1 < len(text) {
				i++
				out.WriteByte(text[i])
			} else if ch == '"' {
				inString = false
			}
		case ch == '"':
			inString = true
			out.WriteByte(ch)
		case ch == '#' || strings.HasPrefix(text[i:], "//"):
			for i < len(text) && text[i] != '\n' {
				i++
			}
			if i < len(text) {
				out.WriteByte('\n')
			}
		case strings.HasPrefix(text[i:], "/*"):
			end := strings.Index(text[i+2:], "*/")
			if end == -1 {
				return out.String()
			}
			i += end + 3
		default:
			out.WriteByte(ch)
		}
	}
	return out.String()
}

// matchingBrace returns the index of the brace closing the one at open, or -1.
func matchingBrace(text string, open int) int {
	depth := 0
	inString := false
	for i := open; i < len(text); i++ {
		ch := text[i]
		switch {
		case inString:
			if ch == '\\' {
				i++
			} else if ch == '"' {
				inString = false
			}
		case ch == '"':
			inString = true
		case ch == '{':
			depth++
		case ch == '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// parseRequiredProviders maps each local provider name to its declared requirement
// for every required_providers block in the HCL text.
func parseRequiredProviders(hcl string) (map[string]requirement, error) {
	text := stripComments(hcl)
	providers := map[string]requirement{}
	for _, header := range headerExpr.FindAllStringIndex(text, -1) {
		start := header[1] - 1
		end := matchingBrace(text, start)
		if end == -1 {
			return nil, fmt.Errorf("unterminated required_providers block")
		}
		body := text[start+1 : end]
		pos := 0
		for pos < len(body) {
			loc := entryStart.FindStringSubmatchIndex(body[pos:])
			if loc == nil {
				break
			}
			name := body[pos+loc[2] : pos+loc[3]]
			opener := body[pos+loc[4] : pos+loc[5]]
			valueStart := pos + loc[1]
			if opener == `"` {
				closeIdx := strings.Index(body[valueStart:], `"`)
				if closeIdx == -1 {
					return nil, fmt.Errorf("unterminated string for provider %q in required_providers", name)
				}
				providers[name] = requirement{Version: body[valueStart : valueStart+closeIdx], HasVersion: true}
				pos = valueStart + closeIdx + 1
				continue
			}
			closeIdx := matchingBrace(body, valueStart-1)
			if closeIdx == -1 {
				return nil, fmt.Errorf("unterminated block for provider %q in required_providers", name)
			}
			req := requirement{}
			for _, match := range attribute.FindAllStringSubmatch(body[valueStart:closeIdx], -1) {
				if match[1] == "source" {
					req.Source = match[2]
				} else {
					req.Version = match[2]
					req.HasVersion = true
				}
			}
			providers[name] = req
			pos = closeIdx + 1
		}
	}
	return providers, nil
}

// providerAddress normalises a required_providers entry to a namespace/name address.
func providerAddress(name, source string) string {
	if source == "" {
		return "hashicorp/" + name
	}
	parts := strings.Split(source, "/")
	if len(parts) < 2 {
		return source
	}
	return strings.Join(parts[len(parts)-2:], "/")
}

const (
	// maxBodyBytes bounds any registry or SHA256SUMS reply.
	maxBodyBytes = 8 << 20
	// maxRedirects bounds the redirects followed for one request.
	maxRedirects = 10
)

// Fetcher returns the body of an HTTPS URL.
type Fetcher func(url string) ([]byte, error)

// HTTPSFetcher returns a Fetcher that only speaks HTTPS (redirects included) and gives up after timeout.
func HTTPSFetcher(timeout time.Duration) Fetcher {
	return HTTPSFetcherWithClient(&http.Client{Timeout: timeout})
}

// HTTPSFetcherWithClient is HTTPSFetcher over a caller-supplied client (its transport and timeout are kept; the
// redirect policy is replaced by one that follows at most maxRedirects HTTPS redirects).
func HTTPSFetcherWithClient(base *http.Client) Fetcher {
	client := *base
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return fmt.Errorf("stopped after %d redirects", maxRedirects)
		}
		if req.URL.Scheme != "https" {
			return fmt.Errorf("refusing redirect to non-HTTPS URL %s", req.URL)
		}
		return nil
	}
	return func(url string) ([]byte, error) {
		if !strings.HasPrefix(url, "https://") {
			return nil, fmt.Errorf("refusing non-HTTPS URL %s", url)
		}
		response, err := client.Get(url)
		if err != nil {
			return nil, fmt.Errorf("fetching %s failed: %w", url, err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("fetching %s failed: HTTP %d", url, response.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, maxBodyBytes+1))
		if err != nil {
			return nil, fmt.Errorf("reading %s failed: %w", url, err)
		}
		if len(body) > maxBodyBytes {
			return nil, fmt.Errorf("fetching %s failed: body exceeds %d bytes", url, maxBodyBytes)
		}
		return body, nil
	}
}

// SHA256SumsURL is the official SHA256SUMS location: releases.hashicorp.com for hashicorp
// providers, the GitHub release otherwise.
func SHA256SumsURL(address, version string) string {
	parts := strings.SplitN(address, "/", 2)
	namespace, name := parts[0], parts[1]
	sums := fmt.Sprintf("terraform-provider-%s_%s_SHA256SUMS", name, version)
	if namespace == "hashicorp" {
		return fmt.Sprintf("https://releases.hashicorp.com/terraform-provider-%s/%s/%s", name, version, sums)
	}
	return fmt.Sprintf("https://github.com/%s/terraform-provider-%s/releases/download/v%s/%s", namespace, name, version, sums)
}

func publishedAt(address, version string, fetch Fetcher) (string, error) {
	url := fmt.Sprintf("https://registry.terraform.io/v2/providers/%s?include=provider-versions", address)
	body, err := fetch(url)
	if err != nil {
		return "", err
	}
	var reply struct {
		Included []struct {
			Type       string `json:"type"`
			Attributes struct {
				Version     string `json:"version"`
				PublishedAt string `json:"published-at"`
			} `json:"attributes"`
		} `json:"included"`
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return "", fmt.Errorf("registry reply from %s is not a provider-versions document: %w", url, err)
	}
	for _, item := range reply.Included {
		if item.Type == "provider-versions" && item.Attributes.Version == version {
			return item.Attributes.PublishedAt, nil
		}
	}
	return "", fmt.Errorf("registry does not list %s %s (%s); check the lock file", address, version, url)
}

func officialSums(url string, fetch Fetcher) (map[string]string, error) {
	body, err := fetch(url)
	if err != nil {
		return nil, err
	}
	sums := map[string]string{}
	for _, line := range strings.Split(string(body), "\n") {
		digest, filename, found := strings.Cut(line, "  ")
		if !found || strings.TrimSpace(filename) == "" {
			continue
		}
		digest = strings.TrimSpace(digest)
		if !sha256Format.MatchString(digest) {
			return nil, fmt.Errorf("%s: %q is not a SHA-256 digest", url, digest)
		}
		sums[strings.TrimSpace(filename)] = digest
	}
	if len(sums) == 0 {
		return nil, fmt.Errorf("%s lists no files", url)
	}
	return sums, nil
}

// Refresh rebuilds the table for every provider version the lock files under root record (online).
func Refresh(root, tablePath string, fetch Fetcher) error {
	_, cutoff, err := LoadTable(tablePath)
	if err != nil {
		return err
	}
	dirs, err := walkDirs(root)
	if err != nil {
		return err
	}
	wanted := map[[2]string]bool{}
	for _, dir := range dirs {
		raw, err := os.ReadFile(filepath.Join(dir, LockName))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		locked, err := parseLock(string(raw))
		if err != nil {
			return fmt.Errorf("%s: %w", filepath.Join(dir, LockName), err)
		}
		for address, entry := range locked {
			wanted[[2]string{address, entry.version}] = true
		}
	}
	if len(wanted) == 0 {
		return fmt.Errorf("no %s files found under %s; nothing to refresh the table from", LockName, root)
	}
	keys := make([][2]string, 0, len(wanted))
	for key := range wanted {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i][0] != keys[j][0] {
			return keys[i][0] < keys[j][0]
		}
		return keys[i][1] < keys[j][1]
	})
	table := Table{Cutoff: cutoff.UTC().Format(time.RFC3339), Providers: map[string]map[string]Entry{}}
	for _, key := range keys {
		address, version := key[0], key[1]
		if !addrFormat.MatchString(address) || !verFormat.MatchString(version) {
			return fmt.Errorf("lock entry %q %q is not a registry address and X.Y.Z version", address, version)
		}
		url := SHA256SumsURL(address, version)
		published, err := publishedAt(address, version, fetch)
		if err != nil {
			return err
		}
		sums, err := officialSums(url, fetch)
		if err != nil {
			return err
		}
		if table.Providers[address] == nil {
			table.Providers[address] = map[string]Entry{}
		}
		table.Providers[address][version] = Entry{PublishedAt: published, SHA256SumsURL: url, SHA256Sums: sums}
	}
	out, err := json.MarshalIndent(table, "", "  ")
	if err != nil {
		return err
	}
	// Write beside the table and rename, so a crash cannot leave a half-written table behind.
	staging, err := os.CreateTemp(filepath.Dir(tablePath), filepath.Base(tablePath)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(staging.Name())
	if _, err := staging.Write(append(out, '\n')); err != nil {
		staging.Close()
		return err
	}
	if err := staging.Close(); err != nil {
		return err
	}
	if err := os.Chmod(staging.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(staging.Name(), tablePath)
}

// defaultTable is the checksum table path relative to -root.
const defaultTable = "scripts/provider-pin-check/provider-checksums.json"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the command and returns its exit status: 0 when the policy holds (or the table was
// refreshed), 1 on any violation or error and 2 on a command-line syntax error.
func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("provider-pin-check", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("root", ".", "repository root to scan")
	table := flags.String("table", defaultTable, "checksum table, relative to -root unless absolute")
	refresh := flags.Bool("refresh", false, "rebuild the checksum table from the lock files (online)")
	timeout := flags.Duration("timeout", 60*time.Second, "per-request timeout for -refresh")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "ERROR: unexpected arguments %v\n", flags.Args())
		return 1
	}
	if *timeout <= 0 {
		fmt.Fprintf(stderr, "ERROR: -timeout must be positive, got %s\n", *timeout)
		return 1
	}
	tablePath := *table
	if !filepath.IsAbs(tablePath) {
		tablePath = filepath.Join(*root, tablePath)
	}
	if *refresh {
		if err := Refresh(*root, tablePath, HTTPSFetcher(*timeout)); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "refreshed %s\n", tablePath)
		return 0
	}
	violations, err := Check(*root, tablePath)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 1
	}
	for _, violation := range violations {
		fmt.Fprintf(stderr, "ERROR: %s\n", violation)
	}
	if len(violations) > 0 {
		return 1
	}
	return 0
}
