//go:build windows

package scheme

import (
	"errors"

	"golang.org/x/sys/windows/registry"
)

// classesRoot is HKCU\Software\Classes, the per-user half of the classes
// root, which needs no administrator.
const classesRoot = `Software\Classes\`

// userClasses is Store over this user's real registry.
type userClasses struct{}

func (userClasses) Get(key, name string) (string, bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, classesRoot+key, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	defer k.Close()
	v, _, err := k.GetStringValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

func (userClasses) Set(key, name, value string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, classesRoot+key, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(name, value)
}

// RegisterThisUser is Register over this Windows user's registry.
func RegisterThisUser(exe string) (bool, error) { return Register(userClasses{}, exe) }
