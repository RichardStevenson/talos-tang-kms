// The extension needs its Tang settings before Talos can mount STATE.
package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode"
)

func (c *config) loadBootConfig() error {
	if c.tangURL != "" && c.thumbprint != "" {
		return nil
	}
	line, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return fmt.Errorf("read kernel command line: %w", err)
	}
	return c.applyBootConfig(string(line))
}

// The kernel command line uses double quotes to preserve whitespace in an
// argument. Only complete, named parameters before the init separator count.
func (c *config) applyBootConfig(line string) error {
	var url, pin string
	var token strings.Builder
	quoted := false
	for _, r := range line + " " {
		if r == '"' {
			quoted = !quoted
			continue
		}
		if quoted || !unicode.IsSpace(r) {
			token.WriteRune(r)
			continue
		}
		arg := token.String()
		token.Reset()
		if arg == "--" {
			break
		}
		name, value, _ := strings.Cut(arg, "=")
		switch name {
		case "talos-tang-kms.url":
			if c.tangURL == "" {
				if url != "" || value == "" {
					return errors.New("expected one nonempty talos-tang-kms.url")
				}
				url = value
			}
		case "talos-tang-kms.thumbprint":
			if c.thumbprint == "" {
				if pin != "" || value == "" {
					return errors.New("expected one nonempty talos-tang-kms.thumbprint")
				}
				pin = value
			}
		}
	}
	if quoted {
		return errors.New("unclosed quote in kernel command line")
	}
	if c.tangURL == "" {
		c.tangURL = url
	}
	if c.thumbprint == "" {
		c.thumbprint = pin
	}
	if c.tangURL == "" || c.thumbprint == "" {
		return errors.New("set both talos-tang-kms.url and talos-tang-kms.thumbprint in the kernel command line or supply --tang-url and --tang-thumbprint")
	}
	return nil
}
