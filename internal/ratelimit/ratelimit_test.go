package ratelimit

import (
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	now := time.Now()
	l := New(3, time.Minute)
	l.Now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		if !l.Allow("k") {
			t.Fatalf("%d-ші рұқсат етілуі керек", i+1)
		}
	}
	if l.Allow("k") || !l.Blocked("k") {
		t.Error("4-ші бұғатталуы керек")
	}
	if !l.Allow("other") {
		t.Error("басқа кілт тәуелсіз")
	}
	now = now.Add(61 * time.Second)
	if l.Blocked("k") || !l.Allow("k") {
		t.Error("терезе өткен соң рұқсат қайтуы керек")
	}
	l.Record("r")
	l.Record("r")
	l.Record("r")
	if !l.Blocked("r") {
		t.Error("Record 3 рет: бұғатталуы керек")
	}
	l.Reset("r")
	if l.Blocked("r") {
		t.Error("Reset кейін бұғат жоқ")
	}
}
