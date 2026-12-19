package filter

import (
	"errors"
	"strings"
	"testing"
)

func wireName(name ...string) []byte {
	var wire []byte
	for _, label := range name {
		wire = append(wire, byte(len(label)))
		wire = append(wire, label...)
	}
	return append(wire, 0)
}

func TestDecodeName_Labels(t *testing.T) {
	wire := wireName("ad", "doubleclick", "net")

	got, err := decodeName(wire)
	if err != nil {
		t.Fatalf("decodeName() error: %v", err)
	}
	if got != "ad.doubleclick.net" {
		t.Errorf("decodeName() = %q, want %q", got, "ad.doubleclick.net")
	}
}

func TestDecodeName_IgnoresPadding(t *testing.T) {
	wire := make([]byte, 256)
	copy(wire, wireName("google", "com"))

	got, err := decodeName(wire)
	if err != nil {
		t.Fatalf("decodeName() error: %v", err)
	}
	if got != "google.com" {
		t.Errorf("decodeName() = %q, want %q", got, "google.com")
	}
}

func TestDecodeName_Root(t *testing.T) {
	got, err := decodeName([]byte{0})
	if err != nil {
		t.Fatalf("decodeName() error: %v", err)
	}
	if got != "" {
		t.Errorf("decodeName() = %q, want %q", got, "")
	}
}

func TestDecodeName_NotTerminated(t *testing.T) {
	wire := wireName("google", "com")
	wire = wire[:len(wire)-1]

	_, err := decodeName(wire)
	if !errors.Is(err, ErrNameNotTerminated) {
		t.Errorf("decodeName() error = %v, want %v", err, ErrNameNotTerminated)
	}
}

func TestDecodeName_LabelPastEnd(t *testing.T) {
	_, err := decodeName([]byte{5, 'a', 'b'})
	if !errors.Is(err, ErrNameNotTerminated) {
		t.Errorf("decodeName() error = %v, want %v", err, ErrNameNotTerminated)
	}
}

func TestDecodeName_LabelTooLong(t *testing.T) {
	_, err := decodeName([]byte{64, 'a'})
	if !errors.Is(err, ErrLabelTooLong) {
		t.Errorf("decodeName() error = %v, want %v", err, ErrLabelTooLong)
	}
}

func TestEncodeName_Labels(t *testing.T) {
	got, err := encodeName("ad.doubleclick.net")
	if err != nil {
		t.Fatalf("encodeName() error: %v", err)
	}

	want := [maxNameLen]byte{}
	copy(want[:], wireName("ad", "doubleclick", "net"))
	if got != want {
		t.Errorf("encodeName() = %v, want %v", got[:24], want[:24])
	}
}

func TestEncodeName_LowercaseAndTrailingDot(t *testing.T) {
	got, err := encodeName("AD.DoubleClick.NET.")
	if err != nil {
		t.Fatalf("encodeName() error: %v", err)
	}

	want, _ := encodeName("ad.doubleclick.net")
	if got != want {
		t.Errorf("encodeName() = %v, want %v", got[:24], want[:24])
	}
}

func TestEncodeName_RoundTrip(t *testing.T) {
	wire, err := encodeName("googleads.g.doubleclick.net")
	if err != nil {
		t.Fatalf("encodeName() error: %v", err)
	}

	got, err := decodeName(wire[:])
	if err != nil {
		t.Fatalf("decodeName() error: %v", err)
	}
	if got != "googleads.g.doubleclick.net" {
		t.Errorf("decodeName(encodeName()) = %q, want %q", got, "googleads.g.doubleclick.net")
	}
}

func TestEncodeName_EmptyLabel(t *testing.T) {
	for _, name := range []string{"", "ad..net", ".net"} {
		_, err := encodeName(name)
		if !errors.Is(err, ErrEmptyLabel) {
			t.Errorf("encodeName(%q) error = %v, want %v", name, err, ErrEmptyLabel)
		}
	}
}

func TestEncodeName_LabelTooLong(t *testing.T) {
	_, err := encodeName(strings.Repeat("a", 64) + ".com")
	if !errors.Is(err, ErrLabelTooLong) {
		t.Errorf("encodeName() error = %v, want %v", err, ErrLabelTooLong)
	}
}

func TestEncodeName_NameTooLong(t *testing.T) {
	label := strings.Repeat("a", 63)
	_, err := encodeName(strings.Join([]string{label, label, label, label}, "."))
	if !errors.Is(err, ErrNameTooLong) {
		t.Errorf("encodeName() error = %v, want %v", err, ErrNameTooLong)
	}
}
