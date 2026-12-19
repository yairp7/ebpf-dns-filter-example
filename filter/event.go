package filter

import (
	"errors"
	"strings"
)

var ErrNameLenOutOfRange = errors.New("name length is out of range")

const maxNameLen = len(Event{}.Qname)

type Event = filterEvent

func (e Event) Name() (string, error) {
	if int(e.QnameLen) > len(e.Qname) {
		return "", ErrNameLenOutOfRange
	}
	return decodeName(e.Qname[:e.QnameLen])
}

var ErrLabelTooLong = errors.New("label is too long")
var ErrNameNotTerminated = errors.New("name is not terminated")
var ErrEmptyLabel = errors.New("name has an empty label")
var ErrNameTooLong = errors.New("name is too long")

func encodeName(name string) ([maxNameLen]byte, error) {
	var wire [maxNameLen]byte

	name = strings.ToLower(strings.TrimSuffix(name, "."))

	pos := 0
	for label := range strings.SplitSeq(name, ".") {
		if label == "" {
			return wire, ErrEmptyLabel
		}
		if len(label) > 63 {
			return wire, ErrLabelTooLong
		}
		// The length byte, the label and the final zero byte all have to fit.
		if pos+1+len(label)+1 > len(wire) {
			return wire, ErrNameTooLong
		}

		wire[pos] = byte(len(label))
		copy(wire[pos+1:], label)
		pos += 1 + len(label)
	}

	return wire, nil
}

func decodeName(wire []byte) (string, error) {
	var labels []string

	for i := 0; i < len(wire); {
		labelLen := int(wire[i])
		if labelLen == 0 {
			return strings.Join(labels, "."), nil
		}
		if labelLen > 63 {
			return "", ErrLabelTooLong
		}

		labelStart := i + 1
		labelEnd := labelStart + labelLen
		if labelEnd > len(wire) {
			return "", ErrNameNotTerminated
		}

		labels = append(labels, string(wire[labelStart:labelEnd]))
		i = labelEnd
	}

	return "", ErrNameNotTerminated
}
