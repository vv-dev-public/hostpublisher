package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	hp "hostpublisher/internal"
)

type Group struct{ ID, Name, Path string }
type Record struct {
	Name, Type, Address, Comment string
	Enabled                      bool
	Groups                       []string
}
type Backup struct {
	Version int
	Groups  []Group
	Records []Record
}

func random() string { var b [16]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }

func group(name string) Group { return Group{random(), name, "/" + random() + "/hosts"} }

const (
	baseID        = "BASE"
	allID         = "ALL"
	backupVersion = 2
)

func systemGroups() []Group {
	return []Group{{baseID, baseID, "/" + random() + "/hosts"}, {allID, allID, "/" + random() + random() + "/hosts"}}
}

func system(id string) bool { return id == baseID || id == allID }

func checkGroup(g Group) error {
	if !hp.Path.MatchString(g.Path) || (len(g.Path) == 71) != (g.ID == allID) {
		return hp.Invalid
	}
	if system(g.ID) {
		if g.Name != g.ID {
			return hp.Invalid
		}
		return nil
	}
	if len(g.ID) != 32 || !hp.Path.MatchString("/"+g.ID+"/hosts") {
		return hp.Invalid
	}
	if system(strings.ToUpper(strings.TrimSpace(g.Name))) {
		return fmt.Errorf("BASE and ALL are reserved group names")
	}
	return nil
}

func (r *Record) normalize() error {
	n, e := hp.Name(r.Name)
	a, t, err := hp.IP(r.Address)
	if e != nil || err != nil || t != r.Type || len(r.Groups) == 0 || utf8.RuneCountInString(r.Comment) > 1024 || !utf8.ValidString(r.Comment) {
		return hp.Invalid
	}
	r.Name = n
	r.Address = a
	sort.Strings(r.Groups)
	return nil
}

func (r Record) key() string { return r.Name + " " + r.Type }

func (b *Backup) render() (map[string][]byte, error) { return b.renderWithComments(nil) }

// Optional publication metadata is separate from private record notes.
func (b *Backup) renderWithComments(comments []string) (map[string][]byte, error) {
	if b.Version != backupVersion || b.Groups == nil || b.Records == nil {
		return nil, hp.Invalid
	}
	paths := map[string]string{}
	names := map[string]bool{}
	out := map[string][]byte{}
	for _, g := range b.Groups {
		if e := checkGroup(g); e != nil {
			return nil, e
		}
		if paths[g.ID] != "" || names[g.Name] || strings.TrimSpace(g.Name) == "" || utf8.RuneCountInString(g.Name) > 64 || !utf8.ValidString(g.Name) {
			return nil, hp.Invalid
		}
		if _, ok := out[g.Path]; ok {
			return nil, hp.Invalid
		}
		paths[g.ID] = g.Path
		names[g.Name] = true
		out[g.Path] = nil
	}
	if paths[baseID] == "" || paths[allID] == "" {
		return nil, hp.Invalid
	}
	for i := range b.Records {
		if e := b.Records[i].normalize(); e != nil {
			return nil, e
		}
	}
	sort.Slice(b.Records, func(i, j int) bool { return b.Records[i].key() < b.Records[j].key() })
	seenBase := map[string]bool{}
	seen := map[string]bool{}
	active := map[string]string{}
	for _, r := range b.Records {
		if r.Enabled && r.Groups[0] == baseID {
			seenBase[r.key()] = true
			active[r.key()] = r.Address
		}
	}
	for _, r := range b.Records {
		for i, id := range r.Groups {
			if seen[r.key()+" "+id] {
				return nil, fmt.Errorf("duplicate in group")
			}
			seen[r.key()+" "+id] = true
			if paths[id] == "" || id == allID || (id == baseID && len(r.Groups) != 1) || i > 0 && id == r.Groups[i-1] {
				return nil, fmt.Errorf("Choose BASE alone or one or more custom groups. ALL is automatic.")
			}
		}
		if !r.Enabled {
			continue
		}
		prior := active[r.key()]
		if prior != "" && prior != r.Address {
			return nil, fmt.Errorf("conflicting enabled address across groups")
		}
		active[r.key()] = r.Address
		line := r.Address + " " + r.Name + "\n"
		// Every output is a subset of ALL. Bound the aggregate before fan-out.
		if prior == "" && len(out[paths[allID]])+len(line) > hp.Max {
			return nil, fmt.Errorf("ALL exceeds 1 MiB")
		}
		if r.Groups[0] == baseID {
			if len(out[paths[allID]])+len(line) > hp.Max {
				return nil, hp.Invalid
			}
			for p := range out {
				out[p] = append(out[p], line...)
			}
		} else {
			if seenBase[r.key()] {
				continue
			}
			for _, id := range r.Groups {
				p := paths[id]
				out[p] = append(out[p], line...)
			}
			if prior != "" {
				continue
			}
			p := paths[allID]
			out[p] = append(out[p], line...)
		}
	}
	var header strings.Builder
	for _, line := range comments {
		if strings.ContainsAny(line, "\r\n\x00") || !utf8.ValidString(line) || header.Len()+len(line)+3 > hp.Max {
			return nil, hp.Invalid
		}
		header.WriteString("# " + line + "\n")
	}
	for p, v := range out {
		if len(v) == 0 {
			out[p] = []byte(hp.Empty)
		}
		if header.Len() > 0 {
			if header.Len()+len(out[p]) > hp.Max {
				return nil, hp.Invalid
			}
			out[p] = append([]byte(header.String()), out[p]...)
		}
	}
	return out, nil
}

func (r Record) id() string { return r.key() + " " + r.Groups[0] }
