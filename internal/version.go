package hp

import (
	"fmt"
	"regexp"
	"strings"
)

const Version = "1.1.1"

var family = Version[:strings.LastIndexByte(Version, '.')]
var ErrVersion = fmt.Errorf("missing or incompatible configuration version (expected %s.x)", family)
var release = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

func Compatible(version string) bool {
	return release.MatchString(version) && strings.HasPrefix(version, family+".")
}
