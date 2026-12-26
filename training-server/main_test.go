package main

import (
	"bytes"
	"encoding/base32"
	"encoding/binary"
	"fmt"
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
	b.want(204, "192.0.2.1", message(kindReport, 1, 1, 3, report(1, 0)))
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
	if err := nightly(b.dir, b.now); err != nil {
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
	if err := nightly(b.dir, b.now); err != nil {
		t.Fatal(err)
	}
	if b.stored() != 2 {
		t.Error("stored", b.stored())
	}
	if _, err := os.Stat(filepath.Join(b.dir, "archive", "2027-01-01")); err == nil {
		t.Error("followed a link")
	}
	b.now = b.now.AddDate(1, 0, 2)
	if err := nightly(b.dir, b.now); err != nil {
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
	if nightly(b.dir, b.now) == nil {
		t.Fatal("the night should fail")
	}
	for _, name := range []string{blocked, blocked + "." + b.now.UTC().Format("150405")} {
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	if err := nightly(b.dir, b.now); err != nil {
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
	if b.s.invitation(raw) != "" {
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
		} else if code != 503 {
			t.Error(code)
		}
	}
	if b.stored() != good || good == 0 {
		t.Error(good, b.stored())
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
	mux := http.NewServeMux()
	mux.Handle("/v1/", s)
	mux.HandleFunc("/hours", func(_ http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		now = now.Add(time.Duration(n) * time.Hour)
	})
	mux.HandleFunc("/nightly", func(w http.ResponseWriter, _ *http.Request) {
		if err := nightly(dir, now); err != nil {
			w.WriteHeader(500)
		}
	})
	mux.HandleFunc("/invite", func(w http.ResponseWriter, _ *http.Request) {
		code, _ := invite(dir)
		fmt.Fprint(w, code)
	})
	t.Log(http.ListenAndServe(os.Getenv("KARAMAZOV_TRAINING_LISTEN"), mux))
}
