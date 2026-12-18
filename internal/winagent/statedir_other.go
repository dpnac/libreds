//go:build !windows

package winagent

type osDirOps struct{}

func (osDirOps) inspect(string) (bool, bool, error) { return false, false, errNotWindows }
func (osDirOps) quarantine(string, string) error    { return errNotWindows }
func (osDirOps) create(string, string) error        { return errNotWindows }
func (osDirOps) secure(string, string) error        { return errNotWindows }
