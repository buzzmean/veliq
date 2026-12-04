package clientservice

import (
	"errors"
	"github.com/buzzmean/veliq/core/browserproxy"
	"net"
	"runtime"
	"syscall"
)

// До передачи первого байта браузеру можно безопасно повторить только ClientHello.
// Собираем фрагменты ServerHello, чтобы RST между заголовком и телом не закрепил DIRECT.
// После ответа чтения проходят в исходный сокет без копирования и анализа.
type autopilotHello struct {
	net.Conn
	wire    browserproxy.TLSWireObserver
	pending []byte
	done    bool
	answer  func(bool)
}

func (c *autopilotHello) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for !c.done {
		n, err := c.Conn.Read(p[:min(len(p), 65536-len(c.pending))])
		if n > 0 {
			c.pending = append(c.pending, p[:n]...)
			c.wire.ObserveOrigin(p[:n])
			proof := c.wire.Snapshot().Origin
			if proof.ServerHelloComplete || proof.State == "NON_TLS_OR_INVALID_HEADER" || proof.State == "TLS_PLAINTEXT_ALERT_COMPLETE" || len(c.pending) >= 65536 {
				c.done = true
				c.answer(proof.ServerHelloComplete)
				break
			}
		}
		if err != nil {
			return 0, normalizePilotReset(err)
		}
	}
	if len(c.pending) != 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		if len(c.pending) == 0 {
			c.pending = nil
		}
		return n, nil
	}
	return c.Conn.Read(p)
}
func (c *autopilotHello) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return nil
}

func normalizePilotReset(err error) error {
	if runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10054)) {
		return syscall.ECONNRESET
	}
	return err
}
func (c *autopilotHello) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	return n, normalizePilotReset(err)
}
