package jumpstarter

import (
	"testing"
	"time"
)

func TestLeaseDuration(t *testing.T) {
	for text, want := range map[string]time.Duration{
		"03:00:00":  3 * time.Hour,
		"00:30:15":  30*time.Minute + 15*time.Second,
		"27:05:00":  27*time.Hour + 5*time.Minute,
		"100:00:00": 100 * time.Hour,
	} {
		got, err := ParseLeaseDuration(text)
		if err != nil || got != want {
			t.Errorf("ParseLeaseDuration(%q) = %v, %v, want %v", text, got, err, want)
		}
		if back := FormatLeaseDuration(want); back != text {
			t.Errorf("FormatLeaseDuration(%v) = %q, want %q", want, back, text)
		}
	}
	for _, text := range []string{"", "3h", "03:00", "03:60:00", "03:00:60", "-1:00:00", "aa:00:00", "9000:00:00"} {
		if got, err := ParseLeaseDuration(text); err == nil {
			t.Errorf("ParseLeaseDuration(%q) = %v, want an error", text, got)
		}
	}
}
