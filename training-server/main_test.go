package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type bench struct {
	t   *testing.T
	s   *server
	dir string
	now time.Time
}

func start(t *testing.T) *bench {
	b := &bench{t: t, dir: t.TempDir(), now: time.Date(2027, 1, 10, 6, 0, 0, 0, time.UTC)}
	b.restart()
	return b
}

func (b *bench) restart() {
	s, err := newServer(b.dir, func() time.Time { return b.now })
	if err != nil {
		b.t.Fatal(err)
	}
	s.free = func() uint64 { return 1 << 40 }
	b.s = s
}

func report(rows, counts int) []byte {
	b := make([]byte, headSize, 8000)
	b[0], b[9], b[10] = 1, byte(rows), byte(counts)
	for i := 0; i < rows; i++ {
		row := make([]byte, rowSize)
		row[4] = 1
		b = append(b, row...)
	}
	return append(b, make([]byte, counts*countSize)...)
}

func message(kind, who, secret byte, counter uint32, body []byte) []byte {
	b := append([]byte("KZT1"), kind)
	b = append(b, bytes.Repeat([]byte{who}, 16)...)
	b = append(b, bytes.Repeat([]byte{secret}, 32)...)
	return append(binary.BigEndian.AppendUint32(b, counter), body...)
}

func (b *bench) send(from string, msg []byte) int {
	r := httptest.NewRequest(http.MethodPost, "/v1/message", bytes.NewReader(msg))
	r.Header.Set("X-Forwarded-For", from)
	w := httptest.NewRecorder()
	b.s.ServeHTTP(w, r)
	if w.Body.Len() != 0 {
		b.t.Errorf("the answer has a body: %q", w.Body)
	}
	return w.Code
}

func (b *bench) want(code int, from string, msg []byte) {
	b.t.Helper()
	if got := b.send(from, msg); got != code {
		b.t.Fatalf("status %d instead of %d", got, code)
	}
}

func (b *bench) stored() (n int) {
	files, _ := filepath.Glob(filepath.Join(b.dir, "*", "2*"))
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		for _, r := range records(raw) {
			if r.kind == kindReport {
				n++
			}
		}
	}
	return n
}

func TestReportsAndForgeries(t *testing.T) {
	b := start(t)
	b.want(204, "192.0.2.1", message(kindReport, 1, 1, 1, report(128, 64)))
	b.want(429, "192.0.2.1", message(kindReport, 1, 1, 2, report(1, 0))) // one a day
	b.now = b.now.Add(20 * time.Hour)
	b.want(403, "192.0.2.1", message(kindReport, 1, 1, 1, report(1, 0))) // the first one again
	b.want(403, "192.0.2.1", message(kindReport, 1, 9, 5, report(1, 0))) // in someone else's name
	b.want(403, "192.0.2.1", message(kindDelete, 1, 9, 5, nil))
	b.restart() // nothing of this is lost with a restart
	b.want(403, "192.0.2.1", message(kindReport, 1, 1, 1, report(1, 0)))
	b.want(204, "192.0.2.1", message(kindReport, 1, 1, 2, report(1, 0)))
	if b.stored() != 2 {
		t.Fatal("stored", b.stored())
	}
}

func TestOnlyTheLayoutIsAccepted(t *testing.T) {
	b := start(t)
	good := message(kindReport, 1, 1, 1, report(2, 1))
	change := func(at int, v byte) []byte {
		m := bytes.Clone(good)
		m[at] = v
		return m
	}
	row := envelopeSize + headSize
	for name, bad := range map[string][]byte{
		"empty": {}, "short": good[:40], "cut": good[:len(good)-1], "longer": append(bytes.Clone(good), 0),
		"magic": change(0, 'X'), "kind": change(4, 7), "format": change(envelopeSize, 2), "platform": change(envelopeSize+4, 9),
		"group": change(envelopeSize+8, 10), "no rows": change(envelopeSize+9, 0), "more rows": change(envelopeSize+9, 200),
		"flags": change(row, 0x80), "weight 0": change(row+4, 0), "rule without label": change(row+1, 3),
		"join without code": message(kindJoin, 1, 1, 1, nil), "delete with body": message(kindDelete, 1, 1, 1, []byte{1}),
	} {
		if code := b.send("192.0.2.1", bad); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code := b.send("192.0.2.1", make([]byte, 50_000)); code != 400 {
		t.Error("oversized:", code)
	}
	b.want(400, "not an address", good)
	if b.stored() != 0 || len(b.s.routers) != 0 {
		t.Error("something was stored")
	}
	for _, path := range []string{"/", "/v1/message/../../etc", "/v1/reports"} {
		w := httptest.NewRecorder()
		b.s.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, nil))
		if w.Code != 404 {
			t.Error(path, w.Code)
		}
	}
	w := httptest.NewRecorder()
	b.s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/message", nil))
	if w.Code != 404 {
		t.Error("GET", w.Code)
	}
}

func TestLimits(t *testing.T) {
	b := start(t)
	for i := byte(0); i < newPerRange; i++ {
		b.want(204, "192.0.2."+strconv.Itoa(int(i)), message(kindReport, i, 1, 1, report(1, 0)))
	}
	b.want(429, "192.0.2.77", message(kindReport, 50, 1, 1, report(1, 0)))
	b.want(429, "203.0.113.5, 192.0.2.77", message(kindReport, 50, 1, 1, report(1, 0))) // the first part is made up by the sender
	b.want(204, "2001:db8:1::1", message(kindReport, 50, 1, 1, report(1, 0)))
	b.want(204, "2001:db8:1:2::1", message(kindReport, 51, 1, 1, report(1, 0)))
	for i := 0; i < askedPerRange+5; i++ {
		b.send("198.51.100.1", []byte("KZT1"+strings.Repeat("x", 90)))
	}
	bad := message(kindReport, 1, 9, 9, report(1, 0))
	for i := 0; i < askedPerRange; i++ {
		b.send("198.51.100.1", bad)
	}
	b.want(429, "198.51.100.1", bad)
	files, _ := filepath.Glob(filepath.Join(b.dir, "*", "*"))
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		if bytes.Contains(raw, []byte("192.0.2")) || bytes.Contains(raw, netip.MustParseAddr("192.0.2.1").AsSlice()) {
			t.Error("an address is stored in", f)
		}
	}
}

func TestInvitations(t *testing.T) {
	b := start(t)
	text, err := invite(b.dir)
	if err != nil {
		t.Fatal(err)
	}
	code, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(text, "-", ""))
	if err != nil || len(code) != 16 {
		t.Fatal(text, err)
	}
	b.want(403, "192.0.2.1", message(kindJoin, 1, 1, 1, make([]byte, 16)))
	b.want(204, "192.0.2.1", message(kindJoin, 1, 1, 2, code))
	b.want(403, "192.0.2.1", message(kindJoin, 2, 2, 1, code)) // once only
	b.restart()
	b.want(403, "192.0.2.1", message(kindJoin, 2, 2, 1, code))
	b.want(204, "192.0.2.1", message(kindJoin, 1, 1, 3, code)) // the same router again: it did not get the first answer
	b.want(204, "192.0.2.1", message(kindReport, 1, 1, 4, report(1, 0)))
	raw, _ := os.ReadFile(filepath.Join(b.dir, "incoming", "2027-01-10"))
	if all := records(raw); len(all) != 2 || all[1].raw[recordHead-5] != 1 {
		t.Error("the report is not from a known router")
	}
	if raw, _ := os.ReadFile(filepath.Join(b.dir, "invites")); bytes.Contains(raw, []byte(text)) {
		t.Error("the code itself is stored")
	}
}

func TestNightlyDeletesAndKeeps(t *testing.T) {
	b := start(t)
	for i := byte(1); i < 4; i++ {
		b.want(204, "192.0.2.1", message(kindReport, i, i, 1, report(1, 0)))
	}
	first := b.now
	b.now = b.now.Add(24 * time.Hour)
	if err := nightly(b.dir, b.now, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(b.dir, "archive", first.Format(dayLayout))); err != nil {
		t.Fatal(err)
	}
	b.want(204, "192.0.2.1", message(kindDelete, 2, 2, 2, nil))
	b.want(204, "192.0.2.1", message(kindDelete, 2, 2, 3, nil))          // again is no error
	b.want(204, "192.0.2.1", message(kindDelete, 77, 1, 1, nil))         // never seen
	b.want(403, "192.0.2.1", message(kindReport, 2, 2, 4, report(1, 0))) // that number is used up
	if err := os.Symlink("/etc/passwd", filepath.Join(b.dir, "incoming", "2027-01-01")); err != nil {
		t.Fatal(err)
	}
	if err := nightly(b.dir, b.now, false); err != nil {
		t.Fatal(err)
	}
	if b.stored() != 2 {
		t.Error("stored", b.stored())
	}
	if _, err := os.Stat(filepath.Join(b.dir, "archive", "2027-01-01")); err == nil {
		t.Error("followed a link")
	}
	b.now = b.now.AddDate(1, 0, 2)
	if err := nightly(b.dir, b.now, false); err != nil {
		t.Fatal(err)
	}
	if b.stored() != 0 {
		t.Error("kept longer than a year")
	}
}

func TestDeletionOutlivesAFailedNight(t *testing.T) {
	b := start(t)
	b.want(204, "192.0.2.1", message(kindReport, 1, 1, 1, report(1, 0)))
	b.want(204, "192.0.2.1", message(kindDelete, 1, 1, 2, nil))
	b.now = b.now.Add(24 * time.Hour)
	b.want(204, "192.0.2.1", message(kindReport, 2, 2, 1, report(1, 0)))
	second := b.now.Format(dayLayout)
	b.now = b.now.Add(24 * time.Hour)
	// The second day cannot be moved, because folders have both of its names.
	blocked := filepath.Join(b.dir, "archive", second)
	for _, name := range []string{blocked, blocked + "." + b.now.UTC().Format("150405")} {
		if err := os.MkdirAll(name, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if nightly(b.dir, b.now, false) == nil {
		t.Fatal("the night should fail")
	}
	for _, name := range []string{blocked, blocked + "." + b.now.UTC().Format("150405")} {
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	if err := nightly(b.dir, b.now, false); err != nil {
		t.Fatal(err)
	}
	if b.stored() != 1 {
		t.Error("stored", b.stored())
	}
}

func TestUnreadableListAcceptsNoCode(t *testing.T) {
	b := start(t)
	code, err := invite(b.dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(code, "-", ""))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(b.dir, "state", "used"), 0o750); err != nil {
		t.Fatal(err)
	}
	if h, _ := b.s.invitation(raw); h != "" {
		t.Error("a code counted as unused although the list could not be read")
	}
}

func TestPowerCut(t *testing.T) {
	b := start(t)
	b.want(204, "192.0.2.1", message(kindReport, 1, 1, 1, report(1, 0)))
	for _, name := range []string{"state/registry", "incoming/2027-01-10"} {
		if err := appendTo(filepath.Join(b.dir, name), []byte{0, 0, 1}); err != nil {
			t.Fatal(err)
		}
	}
	b.restart()
	b.want(204, "192.0.2.1", message(kindReport, 9, 1, 1, report(1, 0))) // the same day goes on
	if len(b.s.routers) != 2 || b.stored() != 2 {
		t.Error("lost", len(b.s.routers), b.stored())
	}
	b.now = b.now.Add(24 * time.Hour)
	b.want(204, "192.0.2.1", message(kindReport, 1, 1, 2, report(1, 0)))
	b.restart()
	if b.s.routers[routerID(bytes.Repeat([]byte{1}, 16))].counter != 2 {
		t.Error("the counter was lost")
	}
}

func TestManyAtOnce(t *testing.T) {
	b := start(t)
	done := make(chan int, 200)
	for i := 0; i < 200; i++ {
		go func() {
			done <- b.send(fmt.Sprintf("10.%d.0.1", i), message(kindReport, byte(i), byte(i), 1, report(100, 10)))
		}()
	}
	good := 0
	for i := 0; i < 200; i++ {
		if code := <-done; code == 204 {
			good++
		} else {
			t.Error(code)
		}
	}
	if b.stored() != good || good == 0 {
		t.Error(good, b.stored())
	}
}

// endless is a body that never comes.
type endless struct{ stop chan struct{} }

func (e endless) Read([]byte) (int, error) { <-e.stop; return 0, io.EOF }

func TestUnfinishedMessagesStopNobodyElse(t *testing.T) {
	b := start(t)
	stop, codes := make(chan struct{}), make(chan int, 300)
	for range 300 {
		go func() {
			r := httptest.NewRequest(http.MethodPost, "/v1/message", endless{stop})
			r.Header.Set("X-Forwarded-For", "198.51.100.1")
			w := httptest.NewRecorder()
			b.s.ServeHTTP(w, r)
			codes <- w.Code
		}()
	}
	for range 300 - openPerRange { // these are refused without a look at the body
		if code := <-codes; code != 503 {
			t.Fatal(code)
		}
	}
	b.want(204, "192.0.2.1", message(kindReport, 1, 1, 1, report(1, 0)))
	close(stop)
	for range openPerRange {
		<-codes
	}
	b.want(400, "198.51.100.1", nil) // its places are free again
	if b.s.openAll != 0 || len(b.s.open) != 0 {
		t.Error("places are lost", b.s.openAll, b.s.open)
	}
}

func TestOnlyTheWebServerInFrontIsBelieved(t *testing.T) {
	b := start(t)
	w := httptest.NewRecorder()
	b.s.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/message", bytes.NewReader(message(kindReport, 1, 1, 1, report(1, 0)))))
	if w.Code != 400 || b.stored() != 0 {
		t.Error(w.Code, b.stored())
	}
}

func TestOneOwnerOfManyRanges(t *testing.T) {
	b := start(t)
	for i := range newPerWide {
		b.want(204, fmt.Sprintf("2001:db8:%x::1", i), message(kindReport, byte(i), 1, 1, report(1, 0)))
	}
	b.want(429, "2001:db8:ffff::1", message(kindReport, 200, 1, 1, report(1, 0)))
	b.want(204, "2001:db9::1", message(kindReport, 200, 1, 1, report(1, 0)))
}

func TestDeletionWorksWithAnOldCounterAndLeavesOnlyTheNumber(t *testing.T) {
	b := start(t)
	b.want(204, "192.0.2.1", message(kindReport, 1, 1, 60, report(1, 0)))
	b.want(403, "192.0.2.1", message(kindDelete, 1, 9, 61, nil)) // not without the secret
	b.want(204, "192.0.2.1", message(kindDelete, 1, 1, 20, nil)) // from an older backup
	b.want(204, "192.0.2.1", message(kindDelete, 1, 1, 20, nil))
	b.want(403, "192.0.2.1", message(kindReport, 1, 1, 61, report(1, 0)))
	b.restart()
	secret := sha256.Sum256(bytes.Repeat([]byte{1}, 32))
	if raw, _ := os.ReadFile(filepath.Join(b.dir, "state", "registry")); len(raw) != registrySize || bytes.Contains(raw, secret[:]) {
		t.Error("more than the number is kept")
	}
}

func TestNothingIsLeftAfterAYear(t *testing.T) {
	b := start(t)
	b.want(204, "192.0.2.1", message(kindReport, 1, 1, 1, report(1, 0)))
	b.want(204, "192.0.2.1", message(kindReport, 2, 1, 1, report(1, 0)))
	b.want(204, "192.0.2.1", message(kindDelete, 2, 1, 2, nil))
	night := func(days int) {
		b.now = b.now.AddDate(0, 0, days)
		if err := nightly(b.dir, b.now, false); err != nil {
			t.Fatal(err)
		}
	}
	night(1)
	night(keepDays)
	list, _ := os.ReadFile(filepath.Join(b.dir, "archive", "deleted"))
	if !strings.HasPrefix(string(list), strings.Repeat("02", 16)+" 2027-01-11") {
		t.Fatalf("the maintainer's copy may still need it: %q", list)
	}
	night(keepDeleted - keepDays + 1)
	b.want(204, "192.0.2.1", message(kindReport, 3, 1, 1, report(1, 0))) // the first message of a day tidies the registry
	for _, name := range []string{"state/registry", "archive/deleted"} {
		raw, err := os.ReadFile(filepath.Join(b.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		for _, who := range []byte{1, 2} {
			if id := bytes.Repeat([]byte{who}, 16); bytes.Contains(raw, id) || strings.Contains(string(raw), hex.EncodeToString(id)) {
				t.Errorf("%s still has router %d", name, who)
			}
		}
	}
	b.restart()
	b.want(403, "192.0.2.1", message(kindReport, 3, 1, 1, report(1, 0))) // and has what came today
}

func TestTheRegistryOf270IsRead(t *testing.T) {
	b := start(t)
	old := router{secret: [32]byte{7}, counter: 9, first: 20800, lastHour: 20830 * 24, deleted: true}
	id := routerID{5}
	if err := os.WriteFile(filepath.Join(b.dir, "state", "registry"), old.encode(id), 0o600); err != nil {
		t.Fatal(err)
	}
	b.restart()
	if got := b.s.routers[id]; got != (router{first: 20830, deleted: true}) {
		t.Error(got)
	}
	if err := os.MkdirAll(filepath.Join(b.dir, "archive"), 0o750); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(b.dir, "archive", "deleted")
	if err := os.WriteFile(list, []byte("aa\nbb\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := nightly(b.dir, b.now, false); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(list); string(raw) != "aa 2027-01-10\nbb 2027-01-10\n" {
		t.Errorf("%q", raw)
	}
}

func TestManyDeletionsWaitForAYes(t *testing.T) {
	b := start(t)
	for i := byte(1); i <= 60; i++ {
		b.want(204, fmt.Sprintf("10.%d.0.1", i), message(kindReport, i, 1, 1, report(1, 0)))
	}
	b.now = b.now.Add(24 * time.Hour)
	night := func(confirmed bool, bad bool, left int) {
		t.Helper()
		if err := nightly(b.dir, b.now, confirmed); (err != nil) != bad || bad && !strings.Contains(err.Error(), "DELETIONS HELD") {
			t.Fatal(err)
		}
		if b.stored() != left {
			t.Fatal("stored", b.stored())
		}
	}
	night(false, false, 60)
	b.want(204, "10.1.0.1", message(kindDelete, 1, 1, 2, nil)) // an honest one
	night(false, false, 59)
	// Whoever took over the receiver can write what it likes into this folder.
	var forged []byte
	for i := byte(2); i <= 60; i++ {
		forged = append(forged, record(kindDelete, 0, routerID(bytes.Repeat([]byte{i}, 16)), false, 9, nil)...)
	}
	if err := os.WriteFile(filepath.Join(b.dir, "incoming", b.now.Format(dayLayout)), forged, 0o640); err != nil {
		t.Fatal(err)
	}
	night(false, true, 59)
	b.now = b.now.Add(24 * time.Hour)
	night(false, true, 59) // the day is moved, the question stays
	if left, _ := filepath.Glob(filepath.Join(b.dir, "incoming", "2*")); len(left) != 0 {
		t.Error("the other work of the night was not done", left)
	}
	night(true, false, 0)
	night(false, false, 0)
}

func TestAFewDeletionsEachNightAreNoticedToo(t *testing.T) {
	b := start(t)
	for i := byte(1); i <= 20; i++ {
		b.want(204, fmt.Sprintf("10.%d.0.1", i), message(kindReport, i, 1, 1, report(1, 0)))
	}
	held := false
	for i := byte(0); i < 4; i++ {
		b.now = b.now.Add(24 * time.Hour)
		for j := byte(1); j <= 3; j++ {
			b.want(204, "192.0.2.1", message(kindDelete, i*3+j, 1, 2, nil))
		}
		held = nightly(b.dir, b.now, false) != nil
	}
	if !held || b.stored() < 10 {
		t.Error(held, b.stored())
	}
	b.now = b.now.AddDate(0, 0, 8) // the held ones are still counted together
	if nightly(b.dir, b.now, false) == nil {
		t.Error("nine deletions were applied without a yes")
	}
	b.now = b.now.AddDate(0, 0, 7) // but nobody waits for ever
	if err := nightly(b.dir, b.now, false); err != nil || b.stored() != 8 {
		t.Error(err, b.stored())
	}
}

func TestOneOwnerOfManyRangesCannotTakeAllPlaces(t *testing.T) {
	s := start(t).s
	n := 0
	for i := 0; i < 100; i++ {
		if s.enter(netip.MustParsePrefix(fmt.Sprintf("2001:db8:%x::/48", i))) {
			n++
		}
	}
	other := netip.MustParsePrefix("2001:db9:1::/48")
	if n != openPerWide || !s.enter(other) {
		t.Error(n)
	}
	for i := 0; i < openPerWide; i++ {
		s.leave(netip.MustParsePrefix(fmt.Sprintf("2001:db8:%x::/48", i)))
	}
	if s.leave(other); len(s.open) != 0 || s.openAll != 0 {
		t.Error(s.open, s.openAll)
	}
}

func TestAFullDiskTakesDeletionsOnly(t *testing.T) {
	b := start(t)
	b.want(204, "192.0.2.1", message(kindReport, 1, 1, 1, report(1, 0)))
	b.s.free = func() uint64 { return minFree - 1 }
	b.want(503, "192.0.2.1", message(kindReport, 2, 1, 1, report(1, 0)))
	b.want(204, "192.0.2.1", message(kindDelete, 1, 1, 2, nil))
	b.s.free = func() uint64 { return minFree }
	b.want(204, "192.0.2.1", message(kindReport, 2, 1, 1, report(1, 0)))
	if err := os.Truncate(filepath.Join(b.dir, "incoming", "2027-01-10"), maxDayBytes+1); err != nil {
		t.Fatal(err)
	}
	b.want(503, "192.0.2.1", message(kindReport, 3, 1, 1, report(1, 0)))
	b.want(204, "192.0.2.1", message(kindDelete, 2, 1, 2, nil))
	if yearly := int64(maxDayBytes) * keepDays; yearly > 25<<30 {
		t.Error("a year may take", yearly>>30, "GB")
	}
}

func FuzzMessage(f *testing.F) {
	f.Add(message(kindReport, 1, 1, 1, report(2, 1)))
	f.Add(message(kindDelete, 1, 1, 2, nil))
	dir := f.TempDir()
	s, err := newServer(dir, time.Now)
	if err != nil {
		f.Fatal(err)
	}
	from := netip.MustParsePrefix("192.0.2.0/24")
	f.Fuzz(func(t *testing.T, msg []byte) {
		s.asked = map[netip.Prefix]int{}
		s.take(from, msg)
		records(msg)
	})
}

// TestHarness serves with a clock that the caller moves, for tests/training_path.py. Without the variable it does nothing.
func TestHarness(t *testing.T) {
	dir := os.Getenv("KARAMAZOV_TRAINING_HARNESS")
	if dir == "" {
		return
	}
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	s, err := newServer(dir, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	s.free = func() uint64 { return 1 << 40 }
	mux := http.NewServeMux()
	mux.Handle("/v1/", s)
	mux.HandleFunc("/hours", func(_ http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		now = now.Add(time.Duration(n) * time.Hour)
	})
	mux.HandleFunc("/nightly", func(w http.ResponseWriter, _ *http.Request) {
		if err := nightly(dir, now, false); err != nil {
			w.WriteHeader(500)
		}
	})
	mux.HandleFunc("/invite", func(w http.ResponseWriter, _ *http.Request) {
		code, _ := invite(dir)
		fmt.Fprint(w, code)
	})
	t.Log(http.ListenAndServe(os.Getenv("KARAMAZOV_TRAINING_LISTEN"), mux))
}
