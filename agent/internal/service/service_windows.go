// Package service installs and runs the agent as a Windows service.
package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"vulnmgr/agent/internal/config"
)

func IsWindowsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type handler struct {
	run func(ctx context.Context)
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.run(ctx)
	}()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		case <-done:
			// The loop exited on its own: report failure so service recovery restarts us.
			cancel()
			return false, 1
		}
	}
}

// Run hands control to the Service Control Manager.
func Run(run func(ctx context.Context)) error {
	return svc.Run(config.ServiceName, &handler{run: run})
}

// Install creates (or updates) the service and starts it.
func Install(exePath string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service manager: %v", err)
	}
	defer m.Disconnect()

	cfg := mgr.Config{
		DisplayName:      config.ServiceDisplayName,
		Description:      config.ServiceDescription,
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true, // do not compete with boot
	}
	s, err := m.OpenService(config.ServiceName)
	if err == nil {
		cur, cerr := s.Config()
		if cerr == nil {
			cur.BinaryPathName = `"` + exePath + `"`
			cur.DisplayName, cur.Description = cfg.DisplayName, cfg.Description
			cur.StartType, cur.DelayedAutoStart = cfg.StartType, cfg.DelayedAutoStart
			if uerr := s.UpdateConfig(cur); uerr != nil {
				s.Close()
				return fmt.Errorf("update service: %v", uerr)
			}
		}
	} else {
		s, err = m.CreateService(config.ServiceName, exePath, cfg)
		if err != nil {
			return fmt.Errorf("create service: %v", err)
		}
	}
	defer s.Close()

	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: time.Minute},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Minute},
		{Type: mgr.ServiceRestart, Delay: 15 * time.Minute},
	}, uint32((24 * time.Hour).Seconds()))

	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("start service: %v", err)
	}
	return nil
}

// Stop stops the service if it exists and waits for it to stop.
func Stop() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(config.ServiceName)
	if err != nil {
		return nil // not installed
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil || st.State == svc.Stopped {
		return nil
	}
	if _, err := s.Control(svc.Stop); err != nil {
		return fmt.Errorf("stop service: %v", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if st, err := s.Query(); err == nil && st.State == svc.Stopped {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return errors.New("timed out waiting for the service to stop")
}

// Remove deletes the service registration.
func Remove() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(config.ServiceName)
	if err != nil {
		return nil
	}
	defer s.Close()
	return s.Delete()
}

// Status returns a human readable service state. It asks only for query rights,
// so it also works from a non-elevated prompt (mgr.Connect needs full SCM access).
func Status() string {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return "unknown (" + err.Error() + ")"
	}
	defer windows.CloseServiceHandle(scm)
	name, _ := windows.UTF16PtrFromString(config.ServiceName)
	h, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return "not installed"
		}
		return "unknown (" + err.Error() + ")"
	}
	defer windows.CloseServiceHandle(h)
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(h, &st); err != nil {
		return "unknown"
	}
	switch svc.State(st.CurrentState) {
	case svc.Running:
		return "running"
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "starting"
	case svc.StopPending:
		return "stopping"
	}
	return fmt.Sprintf("state %d", st.CurrentState)
}
