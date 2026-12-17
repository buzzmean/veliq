package browserproxy

import (
	"errors"
	"testing"
)

func TestCheckOwnerSID(t *testing.T) {
	failed := errors.New("fixture OS detail")
	for _, tc := range []struct {
		name, expected, actual string
		queryErr, want         error
	}{
		{"match", "owner", "owner", nil, nil},
		{"different", "owner", "other", nil, ErrOwnerSID},
		{"empty_expected", "", "owner", nil, ErrOwnerUnset},
		{"empty_actual", "owner", "", nil, ErrOwnerToken},
		{"both_empty", "", "", nil, ErrOwnerToken},
		{"query_failed", "owner", "", failed, ErrOwnerToken},
		{"matching_partial_value", "owner", "owner", failed, ErrOwnerToken},
		{"different_partial_value", "owner", "other", failed, ErrOwnerToken},
		{"no_expected_and_query_failed", "", "", failed, ErrOwnerToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := CheckOwnerSID(tc.expected, tc.actual, tc.queryErr); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
