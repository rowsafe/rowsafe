package winpg

import (
	"errors"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// systemRegistry reads HKEY_LOCAL_MACHINE (the 64-bit view).
type systemRegistry struct{}

func open(path string) (registry.Key, error) {
	return registry.OpenKey(registry.LOCAL_MACHINE, path, registry.READ|registry.WOW64_64KEY)
}

func (systemRegistry) SubKeys(path string) ([]string, error) {
	k, err := open(path)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer k.Close()
	return k.ReadSubKeyNames(-1)
}

func (systemRegistry) Values(path string) (map[string]any, error) {
	k, err := open(path)
	if errors.Is(err, registry.ErrNotExist) {
		return map[string]any{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer k.Close()
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	for _, n := range names {
		if s, _, err := k.GetStringValue(n); err == nil {
			out[n] = s
		} else if i, _, err := k.GetIntegerValue(n); err == nil {
			out[n] = i
		}
	}
	return out, nil
}

// ServiceState is a Windows service's state (State*).
func ServiceState(name string) string {
	if name == "" {
		return StateUnknown
	}
	m, err := mgr.Connect()
	if err != nil {
		return StateUnknown
	}
	defer m.Disconnect()
	h, err := windows.OpenService(m.Handle, windows.StringToUTF16Ptr(name), windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return StateUnknown
	}
	s := &mgr.Service{Name: name, Handle: h}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return StateUnknown
	}
	switch st.State {
	case svc.Running:
		return StateRunning
	case svc.Stopped:
		return StateStopped
	}
	return StateUnknown
}

// Discover finds the PostgreSQL servers installed on this machine and
// their services' states.
func Discover() ([]Installation, []string) {
	out, notes := Find(systemRegistry{})
	for i := range out {
		out[i].State = ServiceState(out[i].ServiceID)
	}
	return out, notes
}
