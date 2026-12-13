//go:build windows

package clientservice

import (
	"context"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

const trialPipe = `\\.\pipe\VELIQ-HTTPS-Trial-v1`

func listenTrial(path string) (net.Listener, error) {
	// No network logons, no ordinary interactive accounts. The regular IPC
	// permissions are intentionally insufficient for this machine-wide action.
	return winio.ListenPipe(path, &winio.PipeConfig{
		SecurityDescriptor: "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)",
		InputBufferSize:    64, OutputBufferSize: 64})
}

func (c *Controller) StartTrialControl() {
	if c.continuity == nil || !c.continuity.manual {
		return
	}
	l, err := listenTrial(trialPipe)
	if err != nil {
		slog.Warn("HTTPS trial control unavailable")
		return
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer l.Close()
		stop := context.AfterFunc(c.ctx, func() { l.Close() })
		defer stop()
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			c.serveTrialCommand(conn)
		}
	}()
}

func SendTrialCommand(action string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errContinuityScope
	}
	var cmd byte
	switch action {
	case "start":
		cmd = '+'
	case "stop":
		cmd = '-'
	default:
		return errContinuityScope
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := winio.DialPipeContext(ctx, trialPipe)
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err = conn.SetDeadline(deadline); err != nil {
		return err
	}
	if _, err = conn.Write([]byte{cmd}); err != nil {
		return err
	}
	var reply [1]byte
	if _, err = io.ReadFull(conn, reply[:]); err != nil || reply[0] != 1 {
		return errContinuityScope
	}
	return nil
}
