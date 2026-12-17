//go:build !windows

package winagent

import (
	"errors"
	"time"
)

// systemHost is unavailable outside Windows.
type systemHost struct{}

var errNotWindows = errors.New("winagent: Windows only")

func (systemHost) ComputerName() (string, error)                     { return "", errNotWindows }
func (systemHost) OSInfo() OSInfo                                    { return OSInfo{} }
func (systemHost) BootTime() time.Time                               { return time.Time{} }
func (systemHost) Join(string, string) error                         { return errNotWindows }
func (systemHost) LookupSID(string) (string, error)                  { return "", errNotWindows }
func (systemHost) AddMember(string, string) (bool, error)            { return false, errNotWindows }
func (systemHost) RemoveMember(string, string) error                 { return errNotWindows }
func (systemHost) AddRootCA([]byte) (bool, error)                    { return false, errNotWindows }
func (systemHost) RemoveRootCA(string) error                         { return errNotWindows }
func (systemHost) PolicyString(string, string) (string, bool, error) { return "", false, errNotWindows }
func (systemHost) SetPolicyString(string, string, string) error      { return errNotWindows }
func (systemHost) DeletePolicyValue(string, string) error            { return errNotWindows }
func (systemHost) SetBuiltinAdminPassword(string) (string, error)    { return "", errNotWindows }
