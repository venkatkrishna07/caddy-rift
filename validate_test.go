package caddyrift

import "testing"

func TestValidTunnelName(t *testing.T) {
	valid := []string{
		"myapp", "my-app", "my_app", "app123",
		"team-a-dashboard", "a", "a-b-c-d",
	}
	for _, name := range valid {
		if err := validateTunnelName(name); err != nil {
			t.Errorf("expected %q to be valid, got: %v", name, err)
		}
	}
}

func TestInvalidTunnelName(t *testing.T) {
	invalid := []string{
		"",
		"a/b",
		"a..b",
		"my app",
		"-leading-dash",
		"trailing-dash-",
		"_leading-underscore",
		string(make([]byte, 64)),
		"has\nnewline",
		"has\ttab",
		"<script>alert(1)</script>",
		"../../etc/passwd",
	}
	for _, name := range invalid {
		if err := validateTunnelName(name); err == nil {
			t.Errorf("expected %q to be invalid", name)
		}
	}
}
