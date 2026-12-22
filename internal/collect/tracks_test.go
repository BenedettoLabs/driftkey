package collect

import "testing"

func TestParseTracks(t *testing.T) {
	got, err := ParseTracks([]byte("history\troot\t/root/.bash_history\t/dev/null\nhistory\tx\trelative\t/dev/null\nhistory\n\nlog\t-\t/var/log/wt\x1bmp\t/dev/null\nunit\tauditd.service\tmasked\tinactive\tmasked\tran\nunit\t\t\t\t\t\n#END\nunit\ta\tb\tc\td\t\n"))
	if err != nil || len(got) != 3 || got[0].User != "root" || got[1].User != "" || got[1].Path != "/var/log/wt mp" || got[2].Load != "masked" || !got[2].Ran {
		t.Errorf("%v %+v", err, got)
	}
	if _, err := ParseTracks(nil); err == nil {
		t.Error("an answer cut short is no error")
	}
}
