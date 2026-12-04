package collect

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

// withCOM runs fn on a locked OS thread with COM initialized (MTA) and turns
// any panic from the COM layer into an error so one bad collector never kills the agent.
func withCOM(fn func() error) (err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if e := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); e != nil {
		var oe *ole.OleError
		// S_FALSE (1) = already initialized on this thread: still needs a matching CoUninitialize.
		if !(errors.As(e, &oe) && oe.Code() == 1) {
			return fmt.Errorf("CoInitializeEx: %v", e)
		}
	}
	defer ole.CoUninitialize()

	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("COM panic: %v", r)
		}
	}()
	return fn()
}

func createDispatch(progID string) (*ole.IDispatch, error) {
	unk, err := oleutil.CreateObject(progID)
	if err != nil {
		return nil, fmt.Errorf("create %s: %s", progID, oleErr(err))
	}
	defer unk.Release()
	d, err := unk.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return nil, fmt.Errorf("query IDispatch %s: %s", progID, oleErr(err))
	}
	return d, nil
}

// oleErr formats a COM error with its HRESULT, preferring the inner SCODE that
// Windows Update reports inside DISP_E_EXCEPTION.
func oleErr(err error) string {
	if err == nil {
		return ""
	}
	var oe *ole.OleError
	if errors.As(err, &oe) {
		code := uint32(oe.Code())
		desc := strings.TrimSpace(oe.Description())
		if sub := oe.SubError(); sub != nil {
			if sc, ok := sub.(interface{ SCODE() uint32 }); ok && sc.SCODE() != 0 {
				code = sc.SCODE()
			}
			if desc == "" {
				desc = strings.TrimSpace(sub.Error())
			}
		}
		if desc == "" {
			desc = oe.String()
		}
		return fmt.Sprintf("0x%08X %s", code, desc)
	}
	return err.Error()
}

func getVar(d *ole.IDispatch, name string, params ...interface{}) (*ole.VARIANT, error) {
	if d == nil {
		return nil, errors.New("nil dispatch")
	}
	return oleutil.GetProperty(d, name, params...)
}

func propValue(d *ole.IDispatch, name string) interface{} {
	v, err := getVar(d, name)
	if err != nil || v == nil {
		return nil
	}
	defer v.Clear()
	if v.VT == ole.VT_DISPATCH || v.VT == ole.VT_UNKNOWN {
		return nil
	}
	return v.Value()
}

func propString(d *ole.IDispatch, name string) string {
	switch x := propValue(d, name).(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(x)
	default:
		return strings.TrimSpace(fmt.Sprint(x))
	}
}

func toInt(v interface{}) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int8:
		return int(x), true
	case int16:
		return int(x), true
	case int32:
		return int(x), true
	case int64:
		return int(x), true
	case uint:
		return int(x), true
	case uint8:
		return int(x), true
	case uint16:
		return int(x), true
	case uint32:
		return int(x), true
	case uint64:
		return int(x), true
	case float32:
		return int(x), true
	case float64:
		return int(x), true
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}

func propInt(d *ole.IDispatch, name string) int {
	n, _ := toInt(propValue(d, name))
	return n
}

func propBool(d *ole.IDispatch, name string) bool {
	switch x := propValue(d, name).(type) {
	case bool:
		return x
	default:
		n, ok := toInt(x)
		return ok && n != 0
	}
}

func propTime(d *ole.IDispatch, name string) *time.Time {
	if t, ok := propValue(d, name).(time.Time); ok && t.Year() > 1900 {
		u := t.UTC()
		return &u
	}
	return nil
}

// propDisp returns a child object. The caller owns it and must Release it.
func propDisp(d *ole.IDispatch, name string, params ...interface{}) (*ole.IDispatch, error) {
	v, err := getVar(d, name, params...)
	if err != nil {
		return nil, err
	}
	if v.VT != ole.VT_DISPATCH {
		v.Clear()
		return nil, fmt.Errorf("%s is not an object (vt=%d)", name, v.VT)
	}
	disp := v.ToIDispatch()
	if disp == nil {
		return nil, fmt.Errorf("%s is nil", name)
	}
	return disp, nil
}

// callDisp invokes a method returning an object. The caller must Release it.
func callDisp(d *ole.IDispatch, method string, params ...interface{}) (*ole.IDispatch, error) {
	v, err := oleutil.CallMethod(d, method, params...)
	if err != nil {
		return nil, err
	}
	if v.VT != ole.VT_DISPATCH {
		v.Clear()
		return nil, fmt.Errorf("%s did not return an object (vt=%d)", method, v.VT)
	}
	return v.ToIDispatch(), nil
}

func callInt(d *ole.IDispatch, method string, params ...interface{}) (int, error) {
	v, err := oleutil.CallMethod(d, method, params...)
	if err != nil {
		return 0, err
	}
	defer v.Clear()
	n, _ := toInt(v.Value())
	return n, nil
}

// forEachItem walks a COM collection exposing Count and Item(i).
func forEachItem(coll *ole.IDispatch, fn func(item *ole.IDispatch)) {
	if coll == nil {
		return
	}
	count := propInt(coll, "Count")
	for i := 0; i < count; i++ {
		item, err := propDisp(coll, "Item", i)
		if err != nil {
			continue
		}
		fn(item)
		item.Release()
	}
}

// collectionStrings reads an IStringCollection.
func collectionStrings(coll *ole.IDispatch) []string {
	out := []string{}
	if coll == nil {
		return out
	}
	count := propInt(coll, "Count")
	for i := 0; i < count; i++ {
		v, err := getVar(coll, "Item", i)
		if err != nil {
			continue
		}
		if s, ok := v.Value().(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
		v.Clear()
	}
	return out
}
