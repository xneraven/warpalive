package setup

import (
	"strings"
	"testing"
)

func TestUnit(t *testing.T) {
	u := Unit("/usr/local/bin/warpalive", "127.0.0.1", 41080)
	for _, want := range []string{
		"ExecStart=/usr/local/bin/warpalive connect -p 41080\n",
		"DynamicUser=yes", "StateDirectory=warpalive", "RuntimeDirectory=warpalive",
		"RuntimeDirectoryMode=0755", "Restart=always", "WantedBy=multi-user.target",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("unit lacks %q", want)
		}
	}
	if u := Unit("/x", "0.0.0.0", 1080); !strings.Contains(u, "connect -p 1080 -l 0.0.0.0") {
		t.Errorf("listen not passed:\n%s", u)
	}
}
