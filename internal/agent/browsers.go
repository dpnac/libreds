package agent

import (
	"slices"
	"strings"
)

// MergeAllowlist updates a comma-separated allow list of host names (the
// AuthServerAllowlist policy of Edge and Chrome): the wanted names are
// added, the names the agent added before (managed) and no longer wanted
// are removed, the names set otherwise are kept. It returns the new list
// and the names the agent now manages.
func MergeAllowlist(cur string, want, managed []string) (string, []string) {
	var keep []string
	for _, h := range strings.Split(cur, ",") {
		h = strings.TrimSpace(h)
		if h == "" || slices.ContainsFunc(keep, func(k string) bool { return strings.EqualFold(k, h) }) {
			continue
		}
		wanted := slices.ContainsFunc(want, func(w string) bool { return strings.EqualFold(w, h) })
		if !wanted && slices.ContainsFunc(managed, func(m string) bool { return strings.EqualFold(m, h) }) {
			continue
		}
		keep = append(keep, h)
	}
	var mine []string
	for _, w := range want {
		w = strings.ToLower(strings.TrimSpace(w))
		if w == "" {
			continue
		}
		present := slices.ContainsFunc(keep, func(k string) bool { return strings.EqualFold(k, w) })
		switch {
		case !present:
			keep = append(keep, w)
			mine = append(mine, w)
		case slices.ContainsFunc(managed, func(m string) bool { return strings.EqualFold(m, w) }):
			mine = append(mine, w)
		}
	}
	slices.Sort(mine)
	return strings.Join(keep, ","), slices.Compact(mine)
}
