package software

// Operating system readings (docs/architecture/asset-technologies.md,
// "Operating systems"). A scanner states what an asset runs as one line of
// text ("Linux Kernel 5.14.0-570.22.1.el9_6.x86_64 on Rocky Linux release
// 9.6 (Blue Onyx)", "Microsoft Windows Server 2019 Standard Build 17763",
// "Linux 4.15 - 5.8") and, sometimes, CPE names. ParseOS turns them into
// normalized components: the system (distribution or edition) and, for
// Linux, the kernel, each with a CPE identity, an upstream version and the
// vendor build. CPEs the scanner gives win over what the text says.
//
// Every value a component carries comes from a fixed table or from a
// pattern of digits and a few safe characters: the reading itself, which a
// sensor or an import controls, is kept only as evidence.

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/openctemio/openctem/server/pkg/domain/vulnmatch"
)

// OSKind is the part of an operating system a component is.
type OSKind string

const (
	// OSKindSystem is the distribution or edition (Rocky Linux 9.6,
	// Microsoft Windows Server 2019).
	OSKindSystem OSKind = "system"
	// OSKindKernel is the Linux kernel.
	OSKindKernel OSKind = "kernel"
)

// MaxOSReadingLen bounds the reading ParseOS looks at.
const MaxOSReadingLen = 512

// OSComponent is one normalized part of an operating system reading.
type OSComponent struct {
	Kind OSKind
	// Name is the display name ("Rocky Linux", "Linux Kernel").
	Name string
	// Vendor and Product are the CPE vendor and product.
	Vendor, Product string
	// Version is the upstream version ("9.6", "5.14.0"), "" when unknown.
	Version string
	// Qualifier is the vendor build of Version ("570.22.1.el9_6"), or the
	// distribution that built it, "" for an upstream build.
	Qualifier string
	// Arch is the processor architecture the reading names ("x86_64").
	Arch string
	// FromCPE: a scanner CPE named this component (not only the text).
	FromCPE bool
}

// CPE is the component's CPE 2.3 name, with its version when known.
func (c OSComponent) CPE() string {
	v := c.Version
	if v == "" {
		v = vulnmatch.Any
	}
	return "cpe:2.3:o:" + c.Vendor + ":" + c.Product + ":" + v + ":*:*:*:*:*:*:*"
}

// DisplayVersion is the version as the vendor writes it: the upstream
// version and the vendor build ("5.14.0-570.22.1.el9_6").
func (c OSComponent) DisplayVersion() string {
	if c.Version == "" || c.Qualifier == "" || c.Kind != OSKindKernel {
		return c.Version
	}
	return c.Version + "-" + c.Qualifier
}

// Observation is the software observation of the component, read from
// reading (kept as evidence) at the tool's confidence. Only a component
// with a version, or one a scanner named by CPE (its product is then
// certain), becomes software. A scanner sure of its reading (confidence 80
// or more) is an active probe: the version history takes its change at once.
func (c OSComponent) Observation(reading string, confidence int) (Observation, bool) {
	if c.Version == "" && !c.FromCPE {
		return Observation{}, false
	}
	if len(reading) > MaxEvidenceLen {
		reading = strings.ToValidUTF8(reading[:MaxEvidenceLen], "")
	}
	o := Observation{
		Name: c.Name, Version: c.Version, Qualifier: c.Qualifier, CPE: c.CPE(),
		Source: SourceOS, Evidence: reading, ToolConfidence: confidence,
	}
	if confidence >= StrongConfidence {
		o.Class = ClassProbe
	}
	return o, true
}

// VersionMatchable reports whether upstream version ranges may decide the
// component's CVEs (OSVersionMatchable).
func (c OSComponent) VersionMatchable() bool {
	return OSVersionMatchable(c.Vendor, c.Product, c.Version, c.Qualifier)
}

// OSVersionMatchable reports whether an operating system product seen by OS
// detection may be matched against upstream version ranges. A vendor ships
// fixes without changing the version a scanner reads (a distribution
// back-ports them into its kernel build, a Windows cumulative update moves
// only the update revision), so a range on that version gives false
// positives: the CVEs of such a build come from the scanner's own checks and
// the vendor's advisories. Only two readings are exact: an upstream Linux
// kernel (no vendor build, three version parts) and a Windows build with its
// update revision (four parts).
func OSVersionMatchable(vendor, product, version, qualifier string) bool {
	if qualifier != "" || version == "" {
		return false
	}
	v, ok := vulnmatch.ParseVersion(version)
	if !ok {
		return false
	}
	switch {
	case vendor == osVendorLinux && product == osProductKernel:
		return v.Segments() >= 3 && plainNumbers(version)
	case vendor == osVendorMicrosoft && strings.HasPrefix(product, "windows"):
		return v.Segments() >= 4 && plainNumbers(version)
	}
	return false
}

func plainNumbers(s string) bool {
	for _, r := range s {
		if (r < '0' || r > '9') && r != '.' {
			return false
		}
	}
	return s != ""
}

// osSystem is one known operating system: the words a reading names it by
// (lower case, at a word start), its display name and CPE identity.
type osSystem struct {
	words           string
	name            string
	vendor, product string
	linux           bool
	// tag is the distribution's short name, the qualifier of its kernel builds.
	tag string
}

// osSystems are the systems ParseOS knows, longest words first where one
// starts another.
// The kernel's and Windows' CPE names.
const (
	osVendorLinux     = "linux"
	osProductKernel   = "linux_kernel"
	osKernelName      = "Linux Kernel"
	osVendorMicrosoft = "microsoft"
)

// osSystems is a data table: a name repeated across columns is a value of
// each column, not a shared constant.
//
//nolint:goconst // see above
var osSystems = []osSystem{
	{"rocky linux", "Rocky Linux", "rocky", "rocky_linux", true, "rocky"},
	{"almalinux", "AlmaLinux", "almalinux", "almalinux", true, "almalinux"},
	{"red hat enterprise linux", "Red Hat Enterprise Linux", "redhat", "enterprise_linux", true, "rhel"},
	{"redhat enterprise linux", "Red Hat Enterprise Linux", "redhat", "enterprise_linux", true, "rhel"},
	{"centos stream", "CentOS Stream", "centos", "centos_stream", true, "centos"},
	{"centos", "CentOS", "centos", "centos", true, "centos"},
	{"oracle linux", "Oracle Linux", "oracle", "linux", true, "ol"},
	{"ubuntu", "Ubuntu", "canonical", "ubuntu_linux", true, "ubuntu"},
	{"debian", "Debian", "debian", "debian_linux", true, "debian"},
	{"fedora", "Fedora", "fedoraproject", "fedora", true, "fedora"},
	{"amazon linux", "Amazon Linux", "amazon", "amazon_linux", true, "amzn"},
	{"suse linux enterprise server", "SUSE Linux Enterprise Server", "suse", "linux_enterprise_server", true, "sles"},
	{"opensuse leap", "openSUSE Leap", "opensuse", "leap", true, "opensuse"},
	{"alpine linux", "Alpine Linux", "alpinelinux", "alpine_linux", true, "alpine"},
	{"freebsd", "FreeBSD", "freebsd", "freebsd", false, ""},
	{"vmware esxi", "VMware ESXi", "vmware", "esxi", false, ""},
	{"mac os x", "macOS", "apple", "macos", false, ""},
	{"macos", "macOS", "apple", "macos", false, ""},
}

// osSystemByCPE finds a known system by its CPE identity.
func osSystemByCPE(vendor, product string) (osSystem, bool) {
	for _, s := range osSystems {
		if s.vendor == vendor && s.product == product {
			return s, true
		}
	}
	return osSystem{}, false
}

var (
	// "Linux Kernel 5.14.0-570.22.1.el9_6.x86_64", "Linux 3.10", "Linux 4.15 - 5.8".
	reKernel = regexp.MustCompile(`(?i)\blinux(?:\s+kernel)?\s+v?(\d+(?:\.\d+){0,3})([-+~_][0-9a-z._+~-]*|\.[a-z][0-9a-z._+~-]*)?`)
	// A range after the kernel version: " - 5.8".
	reVersionRange = regexp.MustCompile(`^\s*-\s*\d`)
	// The first version after a system's name, before any parenthesis.
	reSystemVersion = regexp.MustCompile(`^[^\d(]{0,40}?(\d+(?:\.\d+){0,3})\b`)
	// Windows: "Microsoft Windows Server 2012 R2", "Windows 10", "Windows 2016".
	reWindows = regexp.MustCompile(`(?i)\b(?:microsoft\s+)?windows\s+(server\s+)?(\d{4}|11|10|8\.1|8|7)\b(\s+r2\b)?`)
	// An NT version: "10.0.17763" or "10.0.17763.5329".
	reNTVersion = regexp.MustCompile(`\b(\d{1,2}\.\d)\.(\d{4,5})(?:\.(\d{1,6}))?\b`)
	// "Build 17763" or "build 17763.5329".
	reNTBuild = regexp.MustCompile(`(?i)\bbuild\s+(\d{4,5})(?:\.(\d{1,6}))?\b`)
)

// archSuffixes are architecture tags a kernel build ends with.
var archSuffixes = []string{"x86_64", "amd64", "aarch64", "arm64", "i686", "i586", "i386", "ppc64le", "s390x", "armv7l", "noarch"}

// ParseOS reads an operating system reading and the CPE names a scanner gave
// for it (cpe:/o:… or cpe:2.3:o:…; others are ignored). It returns the
// system first, then the kernel; nothing when neither is recognized.
func ParseOS(reading string, cpes ...string) []OSComponent {
	reading = osLine(reading)
	var system, kernel *OSComponent
	if reading != "" {
		lower := strings.ToLower(reading)
		kernel = parseKernel(reading)
		system = parseSystem(lower)
		if system == nil {
			system = parseWindows(reading)
		}
		if kernel != nil && kernel.Version != "" && kernel.Qualifier == "" && system != nil {
			// The kernel of a distribution is the distribution's build even
			// when the reading leaves its release out.
			if s, ok := osSystemByCPE(system.Vendor, system.Product); ok && s.linux {
				kernel.Qualifier = s.tag
			}
		}
	}
	for _, raw := range cpes {
		applyScannerCPE(raw, &system, &kernel)
	}
	var out []OSComponent
	if system != nil {
		out = append(out, *system)
	}
	if kernel != nil {
		out = append(out, *kernel)
	}
	return out
}

// osLine is the first line of a reading, trimmed, or "" when it is too long
// or carries control characters.
func osLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	if s == "" || len(s) > MaxOSReadingLen {
		return ""
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return ""
		}
	}
	return strings.Join(strings.Fields(s), " ")
}

func parseKernel(reading string) *OSComponent {
	m := reKernel.FindStringSubmatchIndex(reading)
	if m == nil {
		return nil
	}
	if m[0] > 0 && !strings.Contains(strings.ToLower(reading[m[0]:m[2]]), "kernel") {
		// "Linux 3.10" names a kernel only on its own: in "Rocky Linux 9.6"
		// the number is the distribution's.
		return nil
	}
	k := &OSComponent{Kind: OSKindKernel, Name: osKernelName, Vendor: osVendorLinux, Product: osProductKernel}
	version := reading[m[2]:m[3]]
	if reVersionRange.MatchString(reading[m[1]:]) {
		// A guess between two versions ("Linux 4.15 - 5.8") names no version.
		return k
	}
	k.Version = version
	if m[4] >= 0 {
		rest := strings.ToLower(reading[m[4]:m[5]])
		for _, a := range archSuffixes {
			if strings.HasSuffix(rest, "."+a) || strings.HasSuffix(rest, "-"+a) || strings.HasSuffix(rest, "_"+a) {
				k.Arch = a
				rest = rest[:len(rest)-len(a)-1]
				break
			}
		}
		k.Qualifier = cleanQualifier(strings.TrimLeft(rest, "-+~_."))
	}
	return k
}

func parseSystem(lower string) *OSComponent {
	// A kernel reading names its distribution after " on ".
	scope := lower
	if i := strings.Index(lower, " on "); i >= 0 {
		scope = lower[i+len(" on "):]
	}
	for _, s := range osSystems {
		i := wordIndex(scope, s.words)
		if i < 0 {
			continue
		}
		c := &OSComponent{Kind: OSKindSystem, Name: s.name, Vendor: s.vendor, Product: s.product}
		rest := scope[i+len(s.words):]
		if p := strings.IndexByte(rest, '('); p >= 0 {
			rest = rest[:p]
		}
		if m := reSystemVersion.FindStringSubmatch(rest); m != nil {
			c.Version = m[1]
		}
		return c
	}
	return nil
}

// wordIndex is where words start in s at a word boundary, -1 when absent.
func wordIndex(s, words string) int {
	from := 0
	for {
		i := strings.Index(s[from:], words)
		if i < 0 {
			return -1
		}
		i += from
		end := i + len(words)
		if (i == 0 || !isWordByte(s[i-1])) && (end == len(s) || !isWordByte(s[end])) {
			return i
		}
		from = i + 1
	}
}

func isWordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9'
}

func parseWindows(reading string) *OSComponent {
	m := reWindows.FindStringSubmatch(reading)
	if m == nil {
		return nil
	}
	server, release, r2 := m[1] != "", strings.ToLower(m[2]), m[3] != ""
	if len(release) == 4 {
		server = true // "Windows 2016" names the server edition
	}
	c := &OSComponent{Kind: OSKindSystem, Vendor: osVendorMicrosoft}
	if server {
		if len(release) != 4 {
			return nil // "Windows Server 10" is no edition
		}
		c.Product, c.Name = "windows_server_"+release, "Microsoft Windows Server "+release
		if r2 {
			c.Product += "_r2"
			c.Name += " R2"
		}
	} else {
		c.Product, c.Name = "windows_"+release, "Microsoft Windows "+release
	}
	switch {
	case reNTVersion.MatchString(reading):
		v := reNTVersion.FindStringSubmatch(reading)
		c.Version = v[1] + "." + v[2]
		if v[3] != "" {
			c.Version += "." + v[3]
		}
	case reNTBuild.MatchString(reading) && ntTenFamily(c.Product):
		v := reNTBuild.FindStringSubmatch(reading)
		c.Version = "10.0." + v[1]
		if v[2] != "" {
			c.Version += "." + v[2]
		}
	}
	return c
}

// ntTenFamily: the editions whose NT version is 10.0.
func ntTenFamily(product string) bool {
	switch product {
	case "windows_10", "windows_11", "windows_server_2016", "windows_server_2019", "windows_server_2022", "windows_server_2025":
		return true
	}
	return false
}

// applyScannerCPE folds one scanner CPE into the components: the kernel CPE
// into the kernel, any other operating system CPE into the system. The CPE's
// identity wins; its version wins unless the text's version extends it (the
// CPE says 9, the text 9.6).
func applyScannerCPE(raw string, system, kernel **OSComponent) {
	cpe, err := vulnmatch.ParseCPE(raw)
	if err != nil || cpe.Part != "o" || !cpeToken(cpe.Vendor) || !cpeToken(cpe.Product) {
		return
	}
	version := ""
	if v := cpe.Version; v != vulnmatch.Any && v != vulnmatch.NA && versionToken(v) {
		version = v
	}
	if cpe.Vendor == osVendorLinux && cpe.Product == osProductKernel {
		if *kernel == nil {
			*kernel = &OSComponent{Kind: OSKindKernel, Name: osKernelName, Vendor: osVendorLinux, Product: osProductKernel}
		}
		mergeCPEVersion(*kernel, version)
		(*kernel).FromCPE = true
		return
	}
	c := *system
	switch {
	case c == nil:
		c = &OSComponent{Kind: OSKindSystem, Name: osDisplayName(cpe.Vendor, cpe.Product)}
		*system = c
	case c.FromCPE:
		return // the first system CPE decides
	case c.Vendor != cpe.Vendor || c.Product != cpe.Product:
		c.Name = osDisplayName(cpe.Vendor, cpe.Product)
		if version != "" {
			c.Version = ""
		}
	}
	c.Vendor, c.Product, c.FromCPE = cpe.Vendor, cpe.Product, true
	mergeCPEVersion(c, version)
}

func mergeCPEVersion(c *OSComponent, version string) {
	switch {
	case version == "" || version == c.Version:
	case c.Version == "" || !strings.HasPrefix(c.Version, version+"."):
		// The scanner's structured version wins over the text's; the
		// text's build belonged to the text's version.
		if c.Version != "" && c.Kind == OSKindKernel && c.Version != version {
			c.Qualifier = ""
		}
		c.Version = version
	}
}

// osDisplayName is the name of a CPE identity: the known system's, else the
// product words ("windows_server_2019" → "Windows Server 2019").
func osDisplayName(vendor, product string) string {
	if s, ok := osSystemByCPE(vendor, product); ok {
		return s.name
	}
	words := strings.Fields(strings.ReplaceAll(product, "_", " "))
	for i, w := range words {
		words[i] = strings.ToUpper(w[:1]) + w[1:]
	}
	name := strings.Join(words, " ")
	if vendor == osVendorMicrosoft {
		name = "Microsoft " + name
	}
	return name
}

// cpeToken: a CPE vendor or product made of safe characters only.
func cpeToken(s string) bool {
	if s == "" || len(s) > 64 || s == vulnmatch.Any || s == vulnmatch.NA {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' && r != '.' && r != '-' {
			return false
		}
	}
	return true
}

// versionToken: a version made of safe characters only.
func versionToken(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '.' && r != '_' && r != '-' && r != '+' && r != '~' {
			return false
		}
	}
	return true
}

// VendorUpdates reports whether the link is an operating system build its
// vendor patches in place: the matcher does not read its version, its CVEs
// come from the scanner's checks and the vendor's advisories.
func (l AssetLink) VendorUpdates() bool {
	if l.Source != SourceOS {
		return false
	}
	vendor, product, _ := strings.Cut(l.CPE, ":")
	return !OSVersionMatchable(vendor, product, l.Version, l.Qualifier)
}

// OSComponentsOf reads the evidence an operating system link keeps (the
// reading, or the CPE a scanner gave alone).
func OSComponentsOf(evidence string) []OSComponent {
	e := strings.TrimSpace(evidence)
	if l := strings.ToLower(e); strings.HasPrefix(l, "cpe:") {
		return ParseOS("", e)
	}
	return ParseOS(e)
}

// OSDisplayName is the display name of the operating system product named
// productName (its catalog name, the CPE product for an observed one) in a
// link's evidence; "" when the evidence does not name it.
func OSDisplayName(evidence, productName string) string {
	key := NormalizeName(productName)
	for _, c := range OSComponentsOf(evidence) {
		if c.Product == key || NormalizeName(c.Name) == key {
			return c.Name
		}
	}
	return ""
}
