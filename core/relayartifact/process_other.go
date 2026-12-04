//go:build !linux && !windows

package relayartifact

func processImage(uint32) (string, string, error) { return "", "", ErrProof }

func processOwnsEndpoint(uint32, string) bool { return false }
