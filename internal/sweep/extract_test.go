package sweep

import (
	"fmt"
	"strings"
	"testing"
)

const report = "The attackers (see hxxps://evil[.]example/report) logged in from 203.0.113[.]7:443, then\n" +
	"dropped /tmp/.cache/kw (SHA-256: 9F2C0E8B1D7A4C3E5F6A7B8C9D0E1F2A3B4C5D6E7F8091A2B3C4D5E6F7A8B9C0).\n" +
	"They ran it with /bin/sh and added `sysupd` and and/or a unit, kworkerd.service, e.g. on 127.0.0.1.\n" +
	"MD5 d41d8cd98f00b204e9800998ecf8427e. C2: [2001:db8::7], c2.evil[.]com. Read /etc/passwd with `curl`."

func TestFromReport(t *testing.T) {
	in, more, err := FromReport(report)
	if err != nil || more != 0 {
		t.Fatal(err, more)
	}
	var got []string
	for _, x := range in.Indicators {
		got = append(got, x.Value)
	}
	want := "[203.0.113.7 /tmp/.cache/kw 9f2c0e8b1d7a4c3e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f7a8b9c0 sysupd kworkerd.service 2001:db8::7]"
	if fmt.Sprint(got) != want {
		t.Errorf("indicators\n got %v\nwant %s", got, want)
	}
	var left []string
	for _, u := range in.Unusable {
		left = append(left, u.Input)
	}
	for _, w := range []string{"hxxps://evil[.]example/report", "/bin/sh", "127.0.0.1", "d41d8cd98f00b204e9800998ecf8427e", "c2.evil[.]com", "/etc/passwd"} {
		if !strings.Contains(fmt.Sprint(left), w) {
			t.Errorf("%s is not listed as left out: %v", w, left)
		}
	}
	if len(left) != 6 {
		t.Errorf("left out: %v", left)
	}

	if _, _, err := FromReport(" \n"); err == nil {
		t.Error("an empty report was accepted")
	}
	if _, _, err := FromReport(strings.Repeat("a ", MaxInput)); err == nil {
		t.Error("a huge report was accepted")
	}
	var b strings.Builder
	for i := range MaxIndicators + 5 {
		fmt.Fprintf(&b, "/opt/x/%d\n", i)
	}
	if in, more, err := FromReport(b.String()); err != nil || len(in.Indicators) != MaxIndicators || more != 5 {
		t.Errorf("capped: %d, %d more, %v", len(in.Indicators), more, err)
	}
}

func TestOccurs(t *testing.T) {
	text := Refang(report)
	for v, want := range map[string]bool{
		"203.0.113.7": true, "203.0.113[.]7": true, "sysupd": true, "/tmp/.cache/kw": true, "kworkerd.service": true,
		"9f2c0e8b1d7a4c3e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f7a8b9c0": true,
		"203.0.113.70": false, "3.0.113.7": false, "03.0.113.7": false, "203.0.113": false, "sysup": false, "tmp/.cache/kworker": false, "xmrig": false, "": false, "kworkerd": false,
	} {
		if Occurs(text, v) != want {
			t.Errorf("Occurs(%q) = %v", v, !want)
		}
	}
}

// Words that are also file endings are not indicators.
func TestFromReportOrdinaryWords(t *testing.T) {
	in, _, err := FromReport("They stop a service so that the timer and the target log nothing. The path is /usr/lib/x9.so and the unit x9.service.")
	if err != nil || len(in.Indicators) != 2 || in.Indicators[0].Value != "/usr/lib/x9.so" || in.Indicators[1].Value != "x9.service" {
		t.Errorf("%v %+v", err, in.Indicators)
	}
}
