package collect

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

const (
	microsoftUpdateServiceID = "7971f918-a847-4430-9279-4a52d1efe18d"
	// Hidden updates are included on purpose: hiding an update does not patch the host.
	wuCriteria               = "IsInstalled=0 and Type='Software'"
	wuHistoryMax             = 500
	errUnknownService        = "0x80248014" // WU_E_DS_UNKNOWNSERVICE: Microsoft Update not registered
)

var (
	wuBusy  int32
	kbRegex = regexp.MustCompile(`(?i)\bKB\d{6,8}\b`)
)

// wuProgress collects results as each step finishes, so a timeout in a slow
// search still returns the history and any scan that already completed.
type wuProgress struct {
	mu           sync.Mutex
	scans        []WUScan
	history      []InstalledUpdate
	errs         []CollectorError
	current      string
	currentStart time.Time
}

func (p *wuProgress) begin(source string, start time.Time) {
	p.mu.Lock()
	p.current, p.currentStart = source, start
	p.mu.Unlock()
}

func (p *wuProgress) finish(s WUScan) {
	p.mu.Lock()
	p.scans = append(p.scans, s)
	p.current = ""
	p.mu.Unlock()
}

func (p *wuProgress) addErr(collector, msg string) {
	p.mu.Lock()
	p.errs = append(p.errs, CollectorError{Collector: collector, Error: msg})
	p.mu.Unlock()
}

func (p *wuProgress) skip(source, reason string) {
	p.finish(WUScan{Source: source, Status: "skipped", Error: reason, StartedAt: time.Now().UTC(), Updates: []MissingUpdate{}})
}

// collectWindowsUpdate queries the Windows Update Agent. The COM search cannot be
// cancelled, so on timeout the worker is left to finish in the background and the
// next scan is skipped until it does.
func collectWindowsUpdate(info WUInfo, online bool, timeout time.Duration) ([]WUScan, []InstalledUpdate, []CollectorError) {
	if !atomic.CompareAndSwapInt32(&wuBusy, 0, 1) {
		return []WUScan{{Source: "default", Status: "skipped", StartedAt: time.Now().UTC(), Updates: []MissingUpdate{},
			Error: "previous Windows Update search is still running"}}, []InstalledUpdate{}, nil
	}
	p := &wuProgress{}
	done := make(chan struct{})
	go func() {
		defer atomic.StoreInt32(&wuBusy, 0)
		defer close(done)
		if err := withCOM(func() error { return runWUA(info, online, p) }); err != nil {
			p.addErr("windows_update", err.Error())
		}
	}()

	select {
	case <-done:
	case <-time.After(timeout):
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	scans := append([]WUScan{}, p.scans...)
	if p.current != "" {
		scans = append(scans, WUScan{
			Source: p.current, Status: "timeout", StartedAt: p.currentStart.UTC(), Updates: []MissingUpdate{},
			DurationMs: int64(time.Since(p.currentStart) / time.Millisecond),
			Error:      fmt.Sprintf("search did not finish within %s", timeout),
		})
	}
	history := append([]InstalledUpdate{}, p.history...)
	errs := append([]CollectorError{}, p.errs...)
	return scans, history, errs
}

func runWUA(info WUInfo, online bool, p *wuProgress) error {
	session, err := createDispatch("Microsoft.Update.Session")
	if err != nil {
		return err
	}
	defer session.Release()
	_, _ = oleutil.PutProperty(session, "ClientApplicationID", "VulnMgr Agent")

	// History first: fast, and still useful if a search later times out.
	if searcher, err := callDisp(session, "CreateUpdateSearcher"); err == nil {
		hist, herr := readHistory(searcher)
		searcher.Release()
		p.mu.Lock()
		p.history = hist
		p.mu.Unlock()
		if herr != nil {
			p.addErr("windows_update_history", oleErr(herr))
		}
	}

	// Search the configured source: WSUS when set by policy, otherwise Windows/Microsoft Update.
	p.runScan(session, "default", 0, "")

	// A WSUS-managed host only sees updates approved on WSUS. Asking Microsoft Update
	// directly shows what is really missing.
	if info.wsusInUse() {
		switch {
		case !online:
			p.skip("microsoft_update", "online scan disabled in agent config")
		case info.DoNotConnectToWUInet:
			p.skip("microsoft_update", "blocked by policy DoNotConnectToWindowsUpdateInternetLocations")
		default:
			if e := p.runScan(session, "microsoft_update", 3, microsoftUpdateServiceID); strings.Contains(e, errUnknownService) {
				p.runScan(session, "windows_update", 2, "")
			}
		}
	}
	return nil
}

// runScan performs one search. serverSelection: 0 default, 2 Windows Update, 3 others (by ServiceID).
func (p *wuProgress) runScan(session *ole.IDispatch, source string, serverSelection int, serviceID string) string {
	start := time.Now()
	p.begin(source, start)
	scan := WUScan{Source: source, StartedAt: start.UTC(), Updates: []MissingUpdate{}}
	defer func() {
		scan.DurationMs = int64(time.Since(start) / time.Millisecond)
		p.finish(scan)
	}()

	searcher, err := callDisp(session, "CreateUpdateSearcher")
	if err != nil {
		scan.Status, scan.Error = "error", oleErr(err)
		return scan.Error
	}
	defer searcher.Release()
	_, _ = oleutil.PutProperty(searcher, "Online", true)
	if serverSelection != 0 {
		if _, err := oleutil.PutProperty(searcher, "ServerSelection", int32(serverSelection)); err != nil {
			scan.Status, scan.Error = "error", "set ServerSelection: "+oleErr(err)
			return scan.Error
		}
		if serviceID != "" {
			if _, err := oleutil.PutProperty(searcher, "ServiceID", serviceID); err != nil {
				scan.Status, scan.Error = "error", "set ServiceID: "+oleErr(err)
				return scan.Error
			}
		}
	}

	result, err := callDisp(searcher, "Search", wuCriteria)
	if err != nil {
		scan.Status, scan.Error = "error", oleErr(err)
		return scan.Error
	}
	defer result.Release()

	scan.ResultCode = propInt(result, "ResultCode")
	if updates, err := propDisp(result, "Updates"); err == nil {
		forEachItem(updates, func(u *ole.IDispatch) {
			scan.Updates = append(scan.Updates, readUpdate(u))
		})
		updates.Release()
	}
	// 2 = succeeded, 3 = succeeded with errors (some updates could not be evaluated).
	if scan.ResultCode == 2 || scan.ResultCode == 3 {
		scan.Status = "ok"
	} else {
		scan.Status = "error"
		scan.Error = fmt.Sprintf("search finished with result code %d", scan.ResultCode)
	}
	return scan.Error
}

func readUpdate(u *ole.IDispatch) MissingUpdate {
	m := MissingUpdate{
		Title:          propString(u, "Title"),
		MsrcSeverity:   propString(u, "MsrcSeverity"),
		Type:           propInt(u, "Type"),
		BrowseOnly:     propBool(u, "BrowseOnly"),
		IsHidden:       propBool(u, "IsHidden"),
		IsMandatory:    propBool(u, "IsMandatory"),
		IsDownloaded:   propBool(u, "IsDownloaded"),
		RebootRequired: propBool(u, "RebootRequired"),
		ReleasedAt:     propTime(u, "LastDeploymentChangeTime"),
		SupportURL:     propString(u, "SupportUrl"),
		KBs:            []string{},
		CVEs:           []string{},
		Categories:     []Category{},
	}
	if id, err := propDisp(u, "Identity"); err == nil {
		m.UpdateID = strings.ToLower(propString(id, "UpdateID"))
		m.Revision = propInt(id, "RevisionNumber")
		id.Release()
	}
	if c, err := propDisp(u, "KBArticleIDs"); err == nil {
		for _, kb := range collectionStrings(c) {
			m.KBs = append(m.KBs, "KB"+strings.TrimPrefix(strings.ToUpper(kb), "KB"))
		}
		c.Release()
	}
	if len(m.KBs) == 0 {
		if kb := kbRegex.FindString(m.Title); kb != "" {
			m.KBs = append(m.KBs, strings.ToUpper(kb))
		}
	}
	if c, err := propDisp(u, "CveIDs"); err == nil {
		m.CVEs = collectionStrings(c)
		c.Release()
	}
	if c, err := propDisp(u, "Categories"); err == nil {
		forEachItem(c, func(cat *ole.IDispatch) {
			m.Categories = append(m.Categories, Category{
				ID:   strings.ToLower(propString(cat, "CategoryID")),
				Name: propString(cat, "Name"),
				Type: propString(cat, "Type"),
			})
		})
		c.Release()
	}
	return m
}

func readHistory(searcher *ole.IDispatch) ([]InstalledUpdate, error) {
	out := []InstalledUpdate{}
	total, err := callInt(searcher, "GetTotalHistoryCount")
	if err != nil {
		return out, err
	}
	if total > wuHistoryMax {
		total = wuHistoryMax
	}
	if total <= 0 {
		return out, nil
	}
	coll, err := callDisp(searcher, "QueryHistory", 0, total)
	if err != nil {
		return out, err
	}
	defer coll.Release()
	forEachItem(coll, func(e *ole.IDispatch) {
		if propInt(e, "Operation") != 1 { // 1 = installation, 2 = uninstallation
			return
		}
		title := propString(e, "Title")
		entry := InstalledUpdate{
			KB:          strings.ToUpper(kbRegex.FindString(title)),
			Title:       title,
			InstalledAt: propTime(e, "Date"),
			Source:      "wu_history",
			Result:      wuResultName(propInt(e, "ResultCode")),
		}
		if id, err := propDisp(e, "UpdateIdentity"); err == nil {
			entry.UpdateID = strings.ToLower(propString(id, "UpdateID"))
			id.Release()
		}
		out = append(out, entry)
	})
	return out, nil
}

func wuResultName(code int) string {
	switch code {
	case 0:
		return "not_started"
	case 1:
		return "in_progress"
	case 2:
		return "succeeded"
	case 3:
		return "succeeded_with_errors"
	case 4:
		return "failed"
	case 5:
		return "aborted"
	}
	return fmt.Sprintf("code_%d", code)
}
