package secretstore

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Seal protects plain with DPAPI in machine scope: only this machine can
// open it (copies of the disk elsewhere can't), and the file's access list
// (Restrict) keeps other accounts on this machine out. Machine scope
// because the installer (an administrator) writes secrets the service
// account reads.
func Seal(purpose string, plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, errors.New("nothing to seal")
	}
	ent := entropy(purpose)
	in := windows.DataBlob{Size: uint32(len(plain)), Data: &plain[0]}
	eb := windows.DataBlob{Size: uint32(len(ent)), Data: &ent[0]}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, &eb, 0, nil,
		windows.CRYPTPROTECT_LOCAL_MACHINE|windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	blob := unsafe.Slice(out.Data, out.Size)
	return append(append([]byte{}, sealedMagic...), blob...), nil
}

// Unseal opens a sealed file's bytes; a file that isn't sealed (written by
// hand) is returned as it is.
func Unseal(purpose string, data []byte) ([]byte, error) {
	blob, ok := isSealed(data)
	if !ok {
		return data, nil
	}
	if len(blob) == 0 {
		return nil, errors.New("the sealed secret is empty")
	}
	ent := entropy(purpose)
	in := windows.DataBlob{Size: uint32(len(blob)), Data: &blob[0]}
	eb := windows.DataBlob{Size: uint32(len(ent)), Data: &ent[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, &eb, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, errors.New("the secret can't be opened on this machine (it was sealed on another one, or changed): set it again")
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	plain := unsafe.Slice(out.Data, out.Size)
	res := append([]byte{}, plain...)
	for i := range plain { // don't leave the secret in freed memory
		plain[i] = 0
	}
	return res, nil
}

// Restrict replaces path's access list with AccessList (full control for
// each), without inherited entries.
func Restrict(path string) error {
	inherit := uint32(windows.NO_INHERITANCE)
	if fi, err := os.Stat(path); err != nil {
		return err
	} else if fi.IsDir() {
		inherit = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
	}
	var entries []windows.EXPLICIT_ACCESS
	for _, e := range AccessList() {
		sid, err := windows.StringToSid(e.SID)
		if err != nil {
			return err
		}
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       inherit,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		})
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}
