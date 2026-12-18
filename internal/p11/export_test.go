//go:build linux && (amd64 || arm64)

package p11

// CountObjects counts the objects of the token visible after login.
func (t *Token) CountObjects() int {
	objs, err := t.find()
	if err != nil {
		return -1
	}
	return len(objs)
}
