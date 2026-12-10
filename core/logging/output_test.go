package logging

import "testing"

func TestIsSafeLogOutputPath(t *testing.T) {
	cases := []struct {
		output string
		want   bool
	}{
		{"", true},
		{"stdout", true},
		{"stderr", true},
		{"box.log", true},
		{"logs/box.log", true},
		{"my..log", true},
		{"/etc/cron.d/solovey-ui", false},
		{"/var/log/solovey-ui/box.log", false},
		{"../../etc/passwd", false},
		{"logs/../../../etc/passwd", false},
		{"a/../b", false},
		{"..\\..\\windows", false},
		{"C:\\Windows\\system32", false},
	}
	for _, tc := range cases {
		if got := IsSafeLogOutputPath(tc.output); got != tc.want {
			t.Errorf("IsSafeLogOutputPath(%q) = %v, want %v", tc.output, got, tc.want)
		}
	}
}
