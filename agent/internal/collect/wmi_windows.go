package collect

import (
	"fmt"
	"strings"
	"time"

	ole "github.com/go-ole/go-ole"
)

type wmiResult struct {
	Manufacturer string
	Model        string
	Domain       string
	PartOfDomain bool
	DomainRole   int
	Serial       string
	SMBIOSUUID   string
	OSCaption    string
	HotFixes     []InstalledUpdate
}

// collectWMI reads hardware identity and Win32_QuickFixEngineering. QFE is incomplete
// on Win10+ but is the main installed-patch source on legacy systems.
func collectWMI() (wmiResult, []CollectorError) {
	res := wmiResult{HotFixes: []InstalledUpdate{}}
	errs := []CollectorError{}
	err := withCOM(func() error {
		locator, err := createDispatch("WbemScripting.SWbemLocator")
		if err != nil {
			return err
		}
		defer locator.Release()
		svc, err := callDisp(locator, "ConnectServer", ".", `root\cimv2`)
		if err != nil {
			return fmt.Errorf("WMI ConnectServer: %s", oleErr(err))
		}
		defer svc.Release()

		query := func(q string, fn func(row *ole.IDispatch)) {
			set, err := callDisp(svc, "ExecQuery", q)
			if err != nil {
				errs = append(errs, CollectorError{Collector: "wmi", Error: q + ": " + oleErr(err)})
				return
			}
			defer set.Release()
			count := propInt(set, "Count")
			for i := 0; i < count; i++ {
				row, err := callDisp(set, "ItemIndex", i)
				if err != nil {
					continue
				}
				fn(row)
				row.Release()
			}
		}

		query("SELECT Manufacturer, Model, Domain, PartOfDomain, DomainRole FROM Win32_ComputerSystem", func(r *ole.IDispatch) {
			res.Manufacturer = propString(r, "Manufacturer")
			res.Model = propString(r, "Model")
			res.Domain = propString(r, "Domain")
			res.PartOfDomain = propBool(r, "PartOfDomain")
			res.DomainRole = propInt(r, "DomainRole")
		})
		query("SELECT SerialNumber FROM Win32_BIOS", func(r *ole.IDispatch) {
			res.Serial = propString(r, "SerialNumber")
		})
		query("SELECT UUID FROM Win32_ComputerSystemProduct", func(r *ole.IDispatch) {
			res.SMBIOSUUID = strings.ToUpper(propString(r, "UUID"))
		})
		query("SELECT Caption FROM Win32_OperatingSystem", func(r *ole.IDispatch) {
			res.OSCaption = propString(r, "Caption")
		})
		query("SELECT HotFixID, Description, InstalledOn FROM Win32_QuickFixEngineering", func(r *ole.IDispatch) {
			id := strings.ToUpper(propString(r, "HotFixID"))
			if id == "" || id == "FILE 1" {
				return
			}
			res.HotFixes = append(res.HotFixes, InstalledUpdate{
				KB:          id,
				Title:       id,
				Source:      "qfe",
				Description: propString(r, "Description"),
				InstalledAt: parseQFEDate(propString(r, "InstalledOn")),
			})
		})
		return nil
	})
	if err != nil {
		errs = append(errs, CollectorError{Collector: "wmi", Error: err.Error()})
	}
	return res, errs
}

// parseQFEDate handles the common InstalledOn formats (M/D/YYYY on most systems,
// and a hex FILETIME on some legacy hosts).
func parseQFEDate(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, layout := range []string{"1/2/2006", "01/02/2006", "2006-01-02", "20060102"} {
		if t, err := time.Parse(layout, s); err == nil {
			return &t
		}
	}
	if len(s) == 16 {
		var ft uint64
		if _, err := fmt.Sscanf(s, "%x", &ft); err == nil && ft > 0 {
			// FILETIME: 100ns intervals since 1601-01-01.
			t := time.Unix(0, int64(ft-116444736000000000)*100).UTC()
			if t.Year() > 1990 && t.Year() < 2100 {
				return &t
			}
		}
	}
	return nil
}
