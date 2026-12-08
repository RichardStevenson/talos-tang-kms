package main

import "testing"

func TestBootConfig(t *testing.T) {
	const commandLine = `console=ttyS0 talos-tang-kms.url="https://tang.test" talos-tang-kms.thumbprint=sig quiet`
	for _, tc := range []struct {
		name string
		line string
		in   config
		want config
	}{
		{"boot", commandLine, config{}, config{"https://tang.test", "sig"}},
		{"url-override", commandLine, config{tangURL: "http://other"}, config{"http://other", "sig"}},
		{"pin-override", commandLine, config{thumbprint: "another"}, config{"https://tang.test", "another"}},
		{"ignore-quoted-fields", `x="two talos-tang-kms.url=spurious" ` + commandLine, config{}, config{"https://tang.test", "sig"}},
		{"ignore-init-args", commandLine + " -- talos-tang-kms.thumbprint=spurious", config{}, config{"https://tang.test", "sig"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.in
			if err := got.applyBootConfig(tc.line); err != nil || got != tc.want {
				t.Fatalf("got %+v and error %v, want %+v", got, err, tc.want)
			}
		})
	}
	for _, line := range []string{
		"",
		"talos-tang-kms.url=http://tang",
		commandLine + " talos-tang-kms.thumbprint=sig",
		commandLine + " talos-tang-kms.url=http://other",
		"-- " + commandLine,
	} {
		var c config
		if c.applyBootConfig(line) == nil {
			t.Errorf("accepted missing or ambiguous boot settings in %q", line)
		}
	}
}
