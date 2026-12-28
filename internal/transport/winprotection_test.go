package transport

import (
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// The script runs for real, in Windows' own PowerShell, with a Defender that
// fails as a restarting one does. Only what it asks and how it waits is faked.
func TestWindowsProtectionWaits(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("needs Windows PowerShell; run by .github/workflows/windows.yml")
	}
	const fake = `$script:asked=0;$script:slept=0;function Start-Sleep{$script:slept++};` +
		`function Get-ItemProperty{};` +
		`function Get-CimInstance{param($Namespace,$ClassName,$ErrorAction);` +
		`if($ClassName -eq 'AntiVirusProduct'){if($other){return [pscustomobject]@{displayName='Other AV'}};return};` +
		`if($ClassName -eq 'MSFT_MpPreference'){$script:asked++};` +
		`$c=@(if($ClassName -eq 'MSFT_MpPreference'){$pref}else{$state})[$script:asked-1];` +
		`if($c){Write-Error -Message 'failed' -ErrorId ('HRESULT '+$c) -ErrorAction Stop};` +
		`if($ClassName -eq 'MSFT_MpPreference'){[pscustomobject]@{ExclusionPath='C:\x'}}else{[pscustomobject]@{AMRunningMode='Normal'}}};`
	for _, tt := range []struct {
		name, vars string
		want, not  []string
	}{
		{"works", `$pref=@();$state=@();`, []string{"preference", "defender\tNormal", "slept 0"}, []string{"!\t"}},
		{"both come back", `$pref=@('0x800106ba','0x800106b5');$state=@('0x800106ba','0x8001071a');`, []string{"preference", "exclusion", "defender\tNormal", "slept 2"}, []string{"!\t"}},
		{"only the state fails", `$pref=@();$state=@('0x8001071a');`, []string{"preference", "defender\tNormal", "slept 1"}, []string{"!\t"}},
		{"stays away", `$pref=@('0x800106b5')*9;$state=@('0x8001071a')*9;`, []string{"!\tHRESULT 0x800106b5", "!\tHRESULT 0x8001071a", "slept 3"}, []string{"preference", "defender\t"}},
		{"another error", `$pref=@('0x80041003')*9;$state=@();`, []string{"!\tHRESULT 0x80041003", "defender\tNormal", "slept 0"}, []string{"preference"}},
		{"another antivirus", `$other=1;$pref=@('0x800106ba')*9;$state=@();`, []string{"antivirus\tOther AV", "slept 0"}, []string{"!\t", "preference"}},
	} {
		script := winPrelude + fake + tt.vars + winProtectionBody + `'slept '+$script:slept;` + winEnd
		cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "-")
		cmd.Stdin = strings.NewReader(script + "\r\n")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
		}
		for _, w := range tt.want {
			if !strings.Contains(string(out), w) {
				t.Errorf("%s: no %q in:\n%s", tt.name, w, out)
			}
		}
		for _, w := range tt.not {
			if strings.Contains(string(out), w) {
				t.Errorf("%s: %q in:\n%s", tt.name, w, out)
			}
		}
	}
}
