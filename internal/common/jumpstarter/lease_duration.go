package jumpstarter

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ParseLeaseDuration converts HH:MM:SS, with any number of hours up to a year.
func ParseLeaseDuration(duration string) (time.Duration, error) {
	parts := strings.Split(duration, ":")
	if len(parts) != 3 {
		return 0, fmt.Errorf("invalid lease duration %q: expected HH:MM:SS", duration)
	}

	hours, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, fmt.Errorf("invalid lease duration hours %q", parts[0])
	}
	mins, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, fmt.Errorf("invalid lease duration minutes %q", parts[1])
	}
	secs, err := strconv.Atoi(parts[2])
	if err != nil {
		return 0, fmt.Errorf("invalid lease duration seconds %q", parts[2])
	}
	if hours < 0 || hours > 8760 || mins < 0 || mins >= 60 || secs < 0 || secs >= 60 {
		return 0, fmt.Errorf("invalid lease duration values %q", duration)
	}

	return time.Duration(hours)*time.Hour + time.Duration(mins)*time.Minute + time.Duration(secs)*time.Second, nil
}

// FormatLeaseDuration is the inverse of ParseLeaseDuration.
func FormatLeaseDuration(duration time.Duration) string {
	seconds := int64(duration.Seconds())
	return fmt.Sprintf("%02d:%02d:%02d", seconds/3600, seconds/60%60, seconds%60)
}
