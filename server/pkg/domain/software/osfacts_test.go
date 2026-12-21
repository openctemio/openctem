package software

import "testing"

func TestParseOS(t *testing.T) {
	type comp struct{ kind, name, cpe, version, qualifier, display, arch string }
	cases := []struct {
		name    string
		reading string
		cpes    []string
		want    []comp
	}{
		{
			"nessus distro kernel", "Linux Kernel 5.14.0-570.22.1.el9_6.x86_64 on Rocky Linux release 9.6 (Blue Onyx)",
			[]string{"cpe:/o:linux:linux_kernel"},
			[]comp{
				{"system", "Rocky Linux", "cpe:2.3:o:rocky:rocky_linux:9.6:*:*:*:*:*:*:*", "9.6", "", "9.6", ""},
				{"kernel", "Linux Kernel", "cpe:2.3:o:linux:linux_kernel:5.14.0:*:*:*:*:*:*:*", "5.14.0", "570.22.1.el9_6", "5.14.0-570.22.1.el9_6", "x86_64"},
			},
		},
		{
			"ubuntu kernel", "Linux Kernel 5.15.0-91-generic on Ubuntu 22.04.3 LTS (Jammy Jellyfish)", nil,
			[]comp{
				{"system", "Ubuntu", "cpe:2.3:o:canonical:ubuntu_linux:22.04.3:*:*:*:*:*:*:*", "22.04.3", "", "22.04.3", ""},
				{"kernel", "Linux Kernel", "cpe:2.3:o:linux:linux_kernel:5.15.0:*:*:*:*:*:*:*", "5.15.0", "91-generic", "5.15.0-91-generic", ""},
			},
		},
		{
			"rhel without kernel release", "Linux Kernel 4.18 on Red Hat Enterprise Linux Server release 8.9 (Ootpa)", nil,
			[]comp{
				{"system", "Red Hat Enterprise Linux", "cpe:2.3:o:redhat:enterprise_linux:8.9:*:*:*:*:*:*:*", "8.9", "", "8.9", ""},
				{"kernel", "Linux Kernel", "cpe:2.3:o:linux:linux_kernel:4.18:*:*:*:*:*:*:*", "4.18", "rhel", "4.18-rhel", ""},
			},
		},
		{
			"nmap range", "Linux 4.15 - 5.8", nil,
			[]comp{{"kernel", "Linux Kernel", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", "", "", "", ""}},
		},
		{
			"upstream kernel", "Linux Kernel 6.6.8", nil,
			[]comp{{"kernel", "Linux Kernel", "cpe:2.3:o:linux:linux_kernel:6.6.8:*:*:*:*:*:*:*", "6.6.8", "", "6.6.8", ""}},
		},
		{
			"windows build", "Microsoft Windows Server 2019 Standard Build 17763", nil,
			[]comp{{"system", "Microsoft Windows Server 2019", "cpe:2.3:o:microsoft:windows_server_2019:10.0.17763:*:*:*:*:*:*:*", "10.0.17763", "", "10.0.17763", ""}},
		},
		{
			"windows full build", "Microsoft Windows Server 2022 Datacenter 10.0.20348.2340", nil,
			[]comp{{"system", "Microsoft Windows Server 2022", "cpe:2.3:o:microsoft:windows_server_2022:10.0.20348.2340:*:*:*:*:*:*:*", "10.0.20348.2340", "", "10.0.20348.2340", ""}},
		},
		{
			"windows r2", "Microsoft Windows Server 2012 R2 Standard", nil,
			[]comp{{"system", "Microsoft Windows Server 2012 R2", "cpe:2.3:o:microsoft:windows_server_2012_r2:*:*:*:*:*:*:*:*", "", "", "", ""}},
		},
		{
			"windows desktop nmap", "Microsoft Windows 10 1607", nil,
			[]comp{{"system", "Microsoft Windows 10", "cpe:2.3:o:microsoft:windows_10:*:*:*:*:*:*:*:*", "", "", "", ""}},
		},
		{
			"cpe only", "", []string{"cpe:/o:canonical:ubuntu_linux:20.04"},
			[]comp{{"system", "Ubuntu", "cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:*:*:*:*", "20.04", "", "20.04", ""}},
		},
		{
			"scanner cpe wins over text", "Rocky Linux 9.6", []string{"cpe:2.3:o:rocky:linux:9:*:*:*:*:*:*:*"},
			[]comp{{"system", "Linux", "cpe:2.3:o:rocky:linux:9:*:*:*:*:*:*:*", "9", "", "9", ""}},
		},
		{
			"cpe version extended by text", "Ubuntu 22.04", []string{"cpe:/o:canonical:ubuntu_linux:22"},
			[]comp{{"system", "Ubuntu", "cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:*:*:*:*", "22.04", "", "22.04", ""}},
		},
		{"application cpe ignored", "Linux", []string{"cpe:/a:openbsd:openssh:8.2"}, nil},
		{"unknown", "Some Embedded Thing", nil, nil},
		{"control characters", "Linux Kernel 5.4\x00", nil, nil},
		{"hostile cpe", "", []string{"cpe:2.3:o:a\\:b:c d:1:*:*:*:*:*:*:*"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseOS(tc.reading, tc.cpes...)
			if len(got) != len(tc.want) {
				t.Fatalf("got %d components %+v, want %d", len(got), got, len(tc.want))
			}
			for i, w := range tc.want {
				g := got[i]
				c := comp{string(g.Kind), g.Name, g.CPE(), g.Version, g.Qualifier, g.DisplayVersion(), g.Arch}
				if c != w {
					t.Errorf("component %d = %+v, want %+v", i, c, w)
				}
			}
		})
	}
}

func TestOSVersionMatchable(t *testing.T) {
	cases := []struct {
		vendor, product, version, qualifier string
		want                                bool
	}{
		{"linux", "linux_kernel", "6.6.8", "", true},
		{"linux", "linux_kernel", "5.14.0", "570.22.1.el9_6", false},
		{"linux", "linux_kernel", "4.15", "", false},
		{"linux", "linux_kernel", "", "", false},
		{"microsoft", "windows_server_2019", "10.0.17763", "", false},
		{"microsoft", "windows_server_2019", "10.0.17763.5329", "", true},
		{"canonical", "ubuntu_linux", "22.04", "", false},
		{"rocky", "rocky_linux", "9.6", "", false},
	}
	for _, c := range cases {
		if got := OSVersionMatchable(c.vendor, c.product, c.version, c.qualifier); got != c.want {
			t.Errorf("OSVersionMatchable(%s:%s %s %s) = %v, want %v", c.vendor, c.product, c.version, c.qualifier, got, c.want)
		}
	}
}
