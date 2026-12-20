package secretstore

import (
	"errors"
	"fmt"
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

// CheckRestricted checks that path's access list is AccessList: protected
// from inheritance, with entries for those accounts only.
func CheckRestricted(path string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	ctl, _, err := sd.Control()
	if err != nil {
		return err
	}
	if ctl&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("%s inherits its folder's access list", path)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if dacl == nil {
		return fmt.Errorf("%s has no access list (everyone has access)", path)
	}
	allowed := map[string]bool{}
	for _, e := range AccessList() {
		allowed[e.SID] = true
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if !allowed[sid] {
			return fmt.Errorf("%s also lets %s in", path, sid)
		}
	}
	return nil
}
