package collect

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

// view64 makes 32-bit builds read the native 64-bit registry view. Ignored on 32-bit Windows.
const view64 = registry.WOW64_64KEY

func regOpen(root registry.Key, path string, extra uint32) (registry.Key, error) {
	return registry.OpenKey(root, path, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS|extra)
}

func regString(root registry.Key, path, name string) string {
	k, err := regOpen(root, path, view64)
	if err != nil {
		return ""
	}
	defer k.Close()
	return keyString(k, name)
}

func regInt(root registry.Key, path, name string) (int, bool) {
	k, err := regOpen(root, path, view64)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	return keyInt(k, name)
}

func regKeyExists(root registry.Key, path string) bool {
	k, err := regOpen(root, path, view64)
	if err != nil {
		return false
	}
	k.Close()
	return true
}

func keyString(k registry.Key, name string) string {
	s, _, err := k.GetStringValue(name)
	if err == nil {
		return strings.TrimSpace(strings.TrimRight(s, "\x00"))
	}
	// Some vendors store versions as DWORD.
	if n, _, err := k.GetIntegerValue(name); err == nil {
		return uintToString(n)
	}
	return ""
}

func keyInt(k registry.Key, name string) (int, bool) {
	if n, _, err := k.GetIntegerValue(name); err == nil {
		return int(n), true
	}
	// Some policies are written as REG_SZ "1".
	if s, _, err := k.GetStringValue(name); err == nil {
		s = strings.TrimSpace(s)
		n := 0
		for _, c := range s {
			if c < '0' || c > '9' {
				return 0, false
			}
			n = n*10 + int(c-'0')
		}
		return n, s != ""
	}
	return 0, false
}

func keyValueExists(k registry.Key, name string) bool {
	_, _, err := k.GetValue(name, nil)
	return err == nil
}

func uintToString(n uint64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
