package aisecond

import (
	"path"
	"regexp"
	"strings"
	"unicode"
)

// The second question names only what is known here. A tool, a folder or a file
// can be named like a sentence, so an unknown name is left out or replaced by
// a neutral word instead of being judged by its words. known_test.go keeps the
// tool list in step with the tools the platform ships.

func words(s string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(s) {
		out[w] = true
	}
	return out
}

var (
	knownTools = words(`betterleaks checkov dnsx gcp-dns gitleaks grype httpx katana kics ldap naabu nuclei osv-scanner
		prtg semgrep splunk subfinder tenable_sc trivy trufflehog vcenter zap
		opengrep codeql bandit gosec brakeman eslint snyk sonarqube checkmarx fortify veracode nessus qualys openvas
		burp nmap tfsec terrascan hadolint kube-bench syft dependabot`)

	// knownFolders say what kind of place code is in.
	knownFolders = words(`api app apps assets bin build ci cmd common conf config configs controllers core db deploy
		deployment deployments dist doc docs example examples fixture fixtures generated handlers helm infra integration
		internal k8s lib libs migrations mock mocks models node_modules pkg public routes sample samples script scripts
		seed seeds server services site-packages spec specs sql src static stub stubs templates terraform test testdata
		testing tests third_party tmp tools ui unit utils vendor views web __tests__ __mocks__ .github`)

	knownFiles = words(`dockerfile makefile jenkinsfile docker-compose.yml docker-compose.yaml package.json go.mod
		requirements.txt pom.xml build.gradle .gitlab-ci.yml`)

	cweShape = regexp.MustCompile(`^CWE-[0-9]{1,5}$`)
	cveShape = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)
)

// neutralPath is a code location in known words: folders the platform knows,
// "dir" for any other, and a file by its kind.
func neutralPath(file string) string {
	parts := strings.Split(strings.Trim(strings.ReplaceAll(file, `\`, "/"), "/"), "/")
	last := len(parts) - 1
	for i, p := range parts {
		p = strings.ToLower(p)
		switch {
		case i == last:
			parts[i] = neutralFile(p)
		case knownFolders[p]:
			parts[i] = p
		default:
			parts[i] = "dir"
		}
	}
	return strings.Join(parts, "/")
}

func neutralFile(name string) string {
	if knownFiles[name] {
		return name
	}
	ext := path.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	if !codeFile[ext] {
		ext = ""
	}
	// A test file says so in its name, in one of the usual ways.
	for _, m := range []string{"_test", ".test", "_spec", ".spec"} {
		if strings.HasSuffix(stem, m) {
			return "file" + m + ext
		}
	}
	if strings.HasPrefix(stem, "test_") {
		return "test_file" + ext
	}
	return "file" + ext
}

const (
	maxIdentifier = 40
	maxNameParts  = 3
)

var identifier = regexp.MustCompile(`[\pL_$][\pL\pN_$-]*`)

// neutralNames replaces identifiers that are long enough to be a sentence:
// more than maxIdentifier characters or more than maxNameParts words. The same
// name gets the same replacement, so the code still reads.
func neutralNames(code string) string {
	seen := map[string]string{}
	return identifier.ReplaceAllStringFunc(code, func(id string) string {
		if len([]rune(id)) <= maxIdentifier && nameParts(id) <= maxNameParts {
			return id
		}
		n, ok := seen[id]
		if !ok {
			n = "name" + string(rune('A'+len(seen)%26)) + strings.Repeat("x", len(seen)/26)
			seen[id] = n
		}
		return n
	})
}

// nameParts counts the words of an identifier: snake_case, kebab-case and
// camelCase.
func nameParts(id string) int {
	n, prevLower, start := 0, false, true
	for _, r := range id {
		if r == '_' || r == '-' || r == '$' {
			start, prevLower = true, false
			continue
		}
		if start || prevLower && unicode.IsUpper(r) {
			n++
		}
		start, prevLower = false, unicode.IsLower(r) || unicode.IsDigit(r)
	}
	return n
}
