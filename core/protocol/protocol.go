// Package protocol defines the versioned relay wire format.
package protocol

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
)

const Version byte = 1
const HeaderSize = 5
const MaxPayload = 1472
const OpenSize = 24
const UDP byte = 1
const TCP byte = 2

var ErrFrame = errors.New("invalid protocol frame")

type Open struct {
	Kind        byte
	ID          uint32
	Destination netip.AddrPort
}

func (o Open) Write(w io.Writer) error { return o.WriteOptions(w, false) }
func (o Open) WriteOptions(w io.Writer, burst bool) error {
	return o.WriteGameOpen(w, burst, nil)
}
func (o Open) WriteGameOpen(w io.Writer, burst bool, token *ResumeToken) error {
	return o.writeOpen(w, burst, token, false)
}
func (o Open) WriteVoiceOpen(w io.Writer) error { return o.writeOpen(w, true, nil, true) }
func (o Open) writeOpen(w io.Writer, burst bool, token *ResumeToken, voice bool) error {
	if (o.Kind != UDP && o.Kind != TCP) || o.ID == 0 || !o.Destination.IsValid() || o.Destination.Port() == 0 || o.Destination.Addr().Zone() != "" {
		return ErrFrame
	}
	var b [OpenSize]byte
	b[0] = Version
	b[1] = o.Kind
	binary.BigEndian.PutUint32(b[2:6], o.ID)
	a := o.Destination.Addr().As16()
	copy(b[6:22], a[:])
	binary.BigEndian.PutUint16(b[22:], o.Destination.Port())
	if burst && o.Kind == UDP {
		b[1] = UDP | 0x80
	}
	if voice {
		if o.Kind != UDP {
			return ErrFrame
		}
		b[1] |= 0x20
	}
	if token != nil {
		if o.Kind != UDP {
			return ErrFrame
		}
		b[1] |= 0x40
	}
	n, e := w.Write(b[:])
	if e == nil && n != len(b) {
		return io.ErrShortWrite
	}
	if e == nil && token != nil {
		n, e = w.Write(token[:])
		if e == nil && n != len(token) {
			e = io.ErrShortWrite
		}
	}
	return e
}
func ReadOpen(r io.Reader) (Open, error) { return ReadOpenOptions(r, nil) }
func ReadOpenOptions(r io.Reader, burst *bool) (Open, error) {
	return ReadGameOpen(r, burst, nil, nil)
}
func ReadGameOpen(r io.Reader, burst *bool, resume *bool, token *ResumeToken) (Open, error) {
	return ReadMediaOpen(r, burst, resume, token, nil)
}
func ReadMediaOpen(r io.Reader, burst, resume *bool, token *ResumeToken, voice *bool) (Open, error) {
	var b [OpenSize]byte
	if _, e := io.ReadFull(r, b[:]); e != nil {
		return Open{}, e
	}
	if voice != nil {
		*voice = b[1] == UDP|0x80|0x20
		if *voice {
			b[1] &^= 0x20
		}
	}
	if resume != nil {
		*resume = false
	}
	if resume != nil && b[1]&0x40 != 0 {
		b[1] &^= 0x40
		if b[1]&0x7f != UDP || token == nil {
			return Open{}, ErrFrame
		}
		if _, err := io.ReadFull(r, token[:]); err != nil {
			return Open{}, err
		}
		*resume = true
	}
	if burst != nil {
		*burst = b[1] == UDP|0x80
		if *burst {
			b[1] = UDP
		}
	}
	if b[0] != Version || (b[1] != UDP && b[1] != TCP) {
		return Open{}, ErrFrame
	}
	var a [16]byte
	copy(a[:], b[6:22])
	o := Open{b[1], binary.BigEndian.Uint32(b[2:6]), netip.AddrPortFrom(netip.AddrFrom16(a).Unmap(), binary.BigEndian.Uint16(b[22:]))}
	if o.ID == 0 || o.Destination.Port() == 0 {
		return Open{}, ErrFrame
	}

	return o, nil
}
func Encode(id uint32, p []byte) ([]byte, error) {
	if id == 0 || len(p) > MaxPayload {
		return nil, ErrFrame
	}
	b := make([]byte, HeaderSize+len(p))
	b[0] = Version
	binary.BigEndian.PutUint32(b[1:5], id)
	copy(b[5:], p)
	return b, nil
}
func Decode(b []byte) (uint32, []byte, error) {
	if len(b) < HeaderSize || len(b) > HeaderSize+MaxPayload || b[0] != Version {
		return 0, nil, ErrFrame
	}
	id := binary.BigEndian.Uint32(b[1:5])
	if id == 0 {
		return 0, nil, ErrFrame
	}
	return id, b[5:], nil
}
