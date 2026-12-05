package clientservice

import (
	"bytes"
	"errors"
	"strings"
)

const warzoneBegin = "# BEGIN VELIQ WARZONE"
const warzoneEnd = "# END VELIQ WARZONE"

// Keep every byte outside our block, including BOM, mixed newlines and a
// missing final newline. Prepending the block makes removal reversible.
func warzoneHosts(data []byte, on bool) ([]byte, error) {
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("unsupported hosts encoding")
	}
	bom := []byte{0xef, 0xbb, 0xbf}
	body := bytes.TrimPrefix(data, bom)
	pending := body
	var kept bytes.Buffer
	inside, found := false, false
	for len(pending) > 0 {
		n := bytes.IndexByte(pending, '\n') + 1
		if n == 0 {
			n = len(pending)
		}
		line := pending[:n]
		pending = pending[n:]
		value := strings.TrimSpace(string(line))
		switch value {
		case warzoneBegin:
			if inside || found {
				return nil, errors.New("ambiguous Warzone hosts markers")
			}
			inside, found = true, true
		case warzoneEnd:
			if !inside {
				return nil, errors.New("unmatched Warzone hosts marker")
			}
			inside = false
		default:
			if inside {
				allowed := false
				for _, host := range warzoneDomains {
					if value == "127.0.0.2 "+host {
						allowed = true
						break
					}
				}
				if !allowed {
					return nil, errors.New("unrecognized line in Warzone hosts block")
				}
				continue
			}
			if on {
				fields := strings.Fields(strings.SplitN(value, "#", 2)[0])
				for i := 1; i < len(fields); i++ {
					for _, host := range warzoneDomains {
						if strings.EqualFold(strings.TrimSuffix(fields[i], "."), host) {
							return nil, errors.New("existing unmanaged Warzone hosts entry")
						}
					}
				}
			}
			kept.Write(line)
		}
	}
	if inside {
		return nil, errors.New("unterminated Warzone hosts block")
	}
	var result bytes.Buffer
	result.Write(data[:len(data)-len(body)])
	if on {
		nl := "\r\n"
		if bytes.Contains(body, []byte("\n")) && !bytes.Contains(body, []byte("\r\n")) {
			nl = "\n"
		}
		result.WriteString(warzoneBegin + nl)
		for _, host := range warzoneDomains {
			result.WriteString("127.0.0.2 " + host + nl)
		}
		result.WriteString(warzoneEnd + nl)
	}
	result.Write(kept.Bytes())
	return result.Bytes(), nil
}
