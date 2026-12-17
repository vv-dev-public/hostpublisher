package hp

import (
	"log"
	"time"
)

// Reporter belongs to one sequential worker. Messages must never contain input data.
type Reporter struct {
	last    string
	since   time.Time
	repeats int
}

func (r *Reporter) Result(failure string) {
	if failure == "" {
		if r.last != "" {
			log.Printf("INFO recovered from %s (%d repeated)", r.last, r.repeats)
		}
		*r = Reporter{}
		return
	}
	if failure == r.last {
		r.repeats++
		if time.Since(r.since) < 5*time.Minute {
			return
		}
	} else {
		r.repeats = 0
	}
	log.Printf("WARN %s (%d repeated)", failure, r.repeats)
	r.last = failure
	r.since = time.Now()
	r.repeats = 0
}
