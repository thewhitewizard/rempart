package main

import "testing"

func TestHomeLocation(t *testing.T) {
	if h, err := homeLocation(""); err != nil || h != [2]float64{48.86, 2.35} {
		t.Errorf("default: %v %v", h, err)
	}
	if h, err := homeLocation(" 50.99, 2.13 "); err != nil || h != [2]float64{50.99, 2.13} {
		t.Errorf("parse: %v %v", h, err)
	}
	for _, bad := range []string{"50.99", "a,b", "91,0", "0,181"} {
		if _, err := homeLocation(bad); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}
