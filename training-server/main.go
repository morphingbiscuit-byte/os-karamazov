// Command training-server receives the training data that users of Karamazov agreed to share.
//
//	training-server serve   -data DIR   take reports on 127.0.0.1, behind a web server that does HTTPS
//	training-server nightly -data DIR   move finished days to the archive, apply deletions, drop what is a year old
//	training-server invite  -data DIR   print one invitation code
//	training-server count   -data DIR   how many routers and reports there are
//
// A message has a fixed layout (daemon/karamazov-ml/training_share.py) and is stored as it came. The answer is a status
// code and nothing else: this program has no way to send anything to a router.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	envelopeSize = 4 + 1 + 16 + 32 + 4
	headSize     = 11
	rowSize      = 55
	countSize    = 12
	maxRows      = 128
	maxCounts    = 64
	maxMessage   = 16 * 1024

	kindReport = 1
	kindDelete = 2
	kindJoin   = 3

	betweenReports = 18 // hours
	newPerRange    = 3  // routers a day from one address range
	newPerDay      = 500
	askedPerRange  = 100 // messages an hour from one address range
	maxRouters     = 200_000
	maxDayBytes    = 512 << 20
	keepDays       = 365
	dayLayout      = "2006-01-02"
)

type routerID [16]byte

type router struct {
	secret   [32]byte // its fingerprint
	counter  uint32
	first    uint32 // day of the first message
	lastHour uint32 // hour of the last report
	known    bool
	deleted  bool
}

const registrySize = 16 + 32 + 4 + 4 + 4 + 1

func (r router) encode(id routerID) []byte {
	b := append(append(make([]byte, 0, registrySize), id[:]...), r.secret[:]...)
	for _, v := range []uint32{r.counter, r.first, r.lastHour} {
		b = binary.BigEndian.AppendUint32(b, v)
	}
	var flags byte
	if r.known {
		flags |= 1
	}
	if r.deleted {
		flags |= 2
	}
	return append(b, flags)
}

// The registry is a file that only grows; the last entry of a router counts. It is made small again at each start.
func loadRegistry(path string) (map[routerID]router, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[routerID]router{}, nil
	}
	if err != nil {
		return nil, err
	}
	all := map[routerID]router{}
	for ; len(raw) >= registrySize; raw = raw[registrySize:] { // half an entry at the end is from a power cut
		var id routerID
		var r router
		copy(id[:], raw)
		copy(r.secret[:], raw[16:])
		r.counter = binary.BigEndian.Uint32(raw[48:])
		r.first = binary.BigEndian.Uint32(raw[52:])
		r.lastHour = binary.BigEndian.Uint32(raw[56:])
		r.known, r.deleted = raw[60]&1 != 0, raw[60]&2 != 0
		all[id] = r
	}
	return all, nil
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err = errors.Join(err, tmp.Chmod(mode), tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

type server struct {
	dir string
	now func() time.Time

	mu       sync.Mutex
	routers  map[routerID]router
	registry *os.File
	day      string
	fresh    map[netip.Prefix]int // new routers today, in memory only
	freshAll int
	hour     int64
	asked    map[netip.Prefix]int // messages this hour, in memory only
	busy     chan struct{}
}

func newServer(dir string, now func() time.Time) (*server, error) {
	for _, d := range []string{"state", "incoming"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o750); err != nil {
			return nil, err
		}
	}
	path := filepath.Join(dir, "state", "registry")
	routers, err := loadRegistry(path)
	if err != nil {
		return nil, err
	}
	var all []byte
	for id, r := range routers {
		all = append(all, r.encode(id)...)
	}
	if err := writeFile(path, all, 0o600); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	// Half a record at the end, from a power cut, would hide everything written after it.
	days, _ := filepath.Glob(filepath.Join(dir, "incoming", "2*"))
	for _, day := range days {
		raw, err := os.ReadFile(day)
		if err != nil {
			return nil, err
		}
		whole := 0
		for _, r := range records(raw) {
			whole += len(r.raw)
		}
		if whole < len(raw) {
			if err := os.Truncate(day, int64(whole)); err != nil {
				return nil, err
			}
		}
	}
	return &server{dir: dir, now: now, routers: routers, registry: f, fresh: map[netip.Prefix]int{},
		asked: map[netip.Prefix]int{}, busy: make(chan struct{}, 32)}, nil
}

// addressRange is what one provider customer usually has. It is used for the limits and never stored.
func addressRange(r *http.Request) (netip.Prefix, error) {
	text := r.RemoteAddr
	if at := strings.LastIndex(text, ":"); at >= 0 {
		text = strings.Trim(text[:at], "[]")
	}
	// The web server in front adds the address it saw at the end; whatever stands before it came from outside.
	if list := r.Header.Values("X-Forwarded-For"); len(list) > 0 {
		last := list[len(list)-1]
		text = strings.TrimSpace(last[strings.LastIndex(last, ",")+1:])
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.Prefix(24)
	}
	return addr.Prefix(48)
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/message" || r.Method != http.MethodPost {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	select {
	case s.busy <- struct{}{}:
		defer func() { <-s.busy }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	from, err := addressRange(r)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	msg, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMessage))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.WriteHeader(s.take(from, msg))
}

// take is everything that happens with one message. It gives back the status code.
func (s *server) take(from netip.Prefix, msg []byte) int {
	if len(msg) < envelopeSize || string(msg[:4]) != "KZT1" {
		return http.StatusBadRequest
	}
	kind, body := msg[4], msg[envelopeSize:]
	var id routerID
	copy(id[:], msg[5:21])
	secret := sha256.Sum256(msg[21:53])
	counter := binary.BigEndian.Uint32(msg[53:])
	switch {
	case kind == kindReport && checkReport(body) == nil, kind == kindDelete && len(body) == 0, kind == kindJoin && len(body) == 16:
	default:
		return http.StatusBadRequest
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	hour := now.Unix() / 3600
	if day := now.Format(dayLayout); day != s.day {
		s.day, s.fresh, s.freshAll = day, map[netip.Prefix]int{}, 0
	}
	if hour != s.hour {
		s.hour, s.asked = hour, map[netip.Prefix]int{}
	}
	if s.asked[from]++; s.asked[from] > askedPerRange {
		return http.StatusTooManyRequests
	}

	r, seen := s.routers[id]
	if seen && (subtle.ConstantTimeCompare(r.secret[:], secret[:]) != 1 || counter <= r.counter) {
		return http.StatusForbidden
	}
	if kind == kindDelete && (!seen || r.deleted) {
		return http.StatusNoContent // nothing of it is here
	}
	if r.deleted {
		return http.StatusForbidden
	}
	invited := ""
	if kind == kindJoin {
		if invited = s.invitation(body); invited == "" {
			return http.StatusForbidden
		}
	}
	if !seen {
		if len(s.routers) >= maxRouters || kind != kindJoin && (s.fresh[from] >= newPerRange || s.freshAll >= newPerDay) {
			return http.StatusTooManyRequests
		}
		r = router{secret: secret, first: uint32(hour / 24)}
	}
	if kind == kindReport && r.lastHour != 0 && hour-int64(r.lastHour) < betweenReports {
		return http.StatusTooManyRequests
	}
	r.counter = counter
	var err error
	switch kind {
	case kindReport:
		r.lastHour = uint32(hour)
		err = s.store(id, r, kindReport, body)
	case kindDelete:
		r.deleted = true
		err = s.store(id, r, kindDelete, nil)
	case kindJoin:
		r.known = true
		// The code is spent before it has an effect. After a failure here the user needs a new one.
		if err = appendTo(filepath.Join(s.dir, "state", "used"), []byte(invited+"\n")); err == nil {
			err = s.store(id, r, kindJoin, nil)
		}
	}
	if err == nil {
		err = appendWhole(s.registry, r.encode(id))
	}
	if err != nil {
		log.Printf("not stored: %v", err) // the error of a file, without anything about the router
		return http.StatusServiceUnavailable
	}
	if !seen && kind != kindJoin {
		s.fresh[from]++
		s.freshAll++
	}
	s.routers[id] = r
	return http.StatusNoContent
}

func appendTo(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	return errors.Join(appendWhole(f, data), f.Close())
}

// appendWhole writes all of it or nothing, also on a full disk.
func appendWhole(f *os.File, data []byte) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if err != nil {
		err = errors.Join(err, f.Truncate(info.Size()))
	}
	return err
}

// A record: length of the rest, kind, day it came, router number, known, counter, report.
const recordHead = 4 + 1 + 4 + 16 + 1 + 4

func record(kind byte, day uint32, id routerID, known bool, counter uint32, body []byte) []byte {
	b := binary.BigEndian.AppendUint32(make([]byte, 0, recordHead+len(body)), uint32(recordHead-4+len(body)))
	b = binary.BigEndian.AppendUint32(append(b, kind), day)
	b = append(b, id[:]...)
	if known {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	return append(binary.BigEndian.AppendUint32(b, counter), body...)
}

func (s *server) store(id routerID, r router, kind byte, body []byte) error {
	path := filepath.Join(s.dir, "incoming", s.day)
	if info, err := os.Stat(path); err == nil && info.Size() > maxDayBytes {
		return errors.New("the file of this day is full")
	}
	return appendTo(path, record(kind, uint32(s.now().Unix()/86400), id, r.known, r.counter, body))
}

// checkReport accepts nothing but the layout: no unknown flag, no place for anything else.
func checkReport(b []byte) error {
	if len(b) < headSize {
		return errors.New("too short")
	}
	platform, group, rows, counts := b[4], b[8], int(b[9]), int(b[10])
	if b[0] != 1 || platform > 2 || group > 9 || rows < 1 || rows > maxRows || counts > maxCounts ||
		len(b) != headSize+rows*rowSize+counts*countSize {
		return errors.New("not the layout")
	}
	for i := 0; i < rows; i++ {
		row := b[headSize+i*rowSize:]
		flags, weight := row[0], binary.BigEndian.Uint16(row[3:])
		surprising, label := flags&2 != 0, flags>>2&3
		if flags>>4 != 0 || weight == 0 || surprising && weight != 1 || label == 0 && (row[1] != 0 || row[2] != 0) {
			return errors.New("impossible row")
		}
	}
	return nil
}

func hash(code []byte) string {
	h := sha256.Sum256(code)
	return hex.EncodeToString(h[:])
}

// lines reads a list. One that is not there yet is empty; one that cannot be read is an error, or codes would work twice.
func lines(path string) (map[string]bool, error) {
	out := map[string]bool{}
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for scan := bufio.NewScanner(bytes.NewReader(raw)); scan.Scan(); {
		out[scan.Text()] = true
	}
	return out, nil
}

// invitation gives back the fingerprint of an unused code, or nothing.
func (s *server) invitation(code []byte) string {
	h := hash(code)
	open, err := lines(filepath.Join(s.dir, "invites"))
	used, err2 := lines(filepath.Join(s.dir, "state", "used"))
	if err = errors.Join(err, err2); err != nil {
		log.Printf("invitation not checked: %v", err)
		return ""
	}
	if open[h] && !used[h] {
		return h
	}
	return ""
}

func invite(dir string) (string, error) {
	code := make([]byte, 16)
	if _, err := rand.Read(code); err != nil {
		return "", err
	}
	text := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(code)
	var parts []string
	for ; len(text) > 4; text = text[4:] {
		parts = append(parts, text[:4])
	}
	return strings.Join(append(parts, text), "-"), appendTo(filepath.Join(dir, "invites"), []byte(hash(code)+"\n"))
}

type rec struct {
	raw  []byte
	kind byte
	id   routerID
}

func records(raw []byte) (out []rec) {
	for len(raw) >= recordHead {
		n := int(binary.BigEndian.Uint32(raw)) + 4
		if n < recordHead || n > len(raw) {
			break // cut off by a power cut
		}
		r := rec{raw: raw[:n], kind: raw[4]}
		copy(r.id[:], raw[9:])
		out, raw = append(out, r), raw[n:]
	}
	return out
}

// nightly runs as another user than the server, so a server that was broken into cannot change earlier days.
func nightly(dir string, now time.Time) error {
	incoming, archive := filepath.Join(dir, "incoming"), filepath.Join(dir, "archive")
	if err := os.MkdirAll(archive, 0o750); err != nil {
		return err
	}
	today := now.UTC().Format(dayLayout)
	oldest := now.UTC().AddDate(0, 0, -keepDays).Format(dayLayout)
	list, err := os.ReadDir(incoming)
	if err != nil {
		return err
	}
	gone, err := lines(filepath.Join(archive, "deleted"))
	if err != nil {
		return err
	}
	var fresh, days []string
	for _, e := range list {
		day := e.Name()
		if _, err := time.Parse(dayLayout, day); err != nil || !e.Type().IsRegular() {
			continue // neither a link nor anything else that the server could have put here
		}
		raw, err := os.ReadFile(filepath.Join(incoming, day))
		if err != nil {
			return err
		}
		for _, r := range records(raw) { // of today as well: a deletion takes a day at most
			if id := hex.EncodeToString(r.id[:]); r.kind == kindDelete && !gone[id] {
				gone[id], fresh = true, append(fresh, id)
			}
		}
		if day < today {
			days = append(days, day)
		}
	}
	// The deletions are written down before a day is moved, so that a failure below cannot lose one.
	if len(fresh) > 0 {
		if err := appendTo(filepath.Join(archive, "deleted"), []byte(strings.Join(fresh, "\n")+"\n")); err != nil {
			return err
		}
	}
	for _, day := range days {
		raw, err := os.ReadFile(filepath.Join(incoming, day))
		if err != nil {
			return err
		}
		target := filepath.Join(archive, day)
		if _, err := os.Stat(target); err == nil {
			target += "." + now.UTC().Format("150405") // a day is never replaced
		}
		if err := writeFile(target, raw, 0o440); err != nil {
			return err
		}
		if err := os.Remove(filepath.Join(incoming, day)); err != nil {
			return err
		}
	}
	files, err := os.ReadDir(archive)
	if err != nil {
		return err
	}
	var sums []string
	for _, e := range files {
		name := e.Name()
		if len(name) < len(dayLayout) || name[0] != '2' {
			continue
		}
		path := filepath.Join(archive, name)
		if name[:len(dayLayout)] < oldest {
			if err := os.Remove(path); err != nil {
				return err
			}
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var kept []byte
		for _, r := range records(raw) {
			if !gone[hex.EncodeToString(r.id[:])] {
				kept = append(kept, r.raw...)
			}
		}
		if len(kept) != len(raw) {
			if err := writeFile(path, kept, 0o440); err != nil {
				return err
			}
		}
		sums = append(sums, hash(kept)+"  "+name)
	}
	sort.Strings(sums)
	return writeFile(filepath.Join(archive, "SHA256SUMS"), []byte(strings.Join(sums, "\n")+"\n"), 0o440)
}

func count(dir string) string {
	reports, routers := 0, map[routerID]bool{}
	for _, sub := range []string{"incoming", "archive"} {
		files, _ := os.ReadDir(filepath.Join(dir, sub))
		for _, e := range files {
			if raw, err := os.ReadFile(filepath.Join(dir, sub, e.Name())); err == nil && e.Name()[0] == '2' {
				for _, r := range records(raw) {
					if r.kind == kindReport {
						reports++
						routers[r.id] = true
					}
				}
			}
		}
	}
	return fmt.Sprintf("%d routers, %d reports", len(routers), reports)
}

func main() {
	if len(os.Args) < 2 {
		log.Fatal("use: training-server serve|nightly|invite|count -data DIR")
	}
	flags := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	dir := flags.String("data", "/var/lib/karamazov-training", "folder with the data")
	listen := flags.String("listen", "127.0.0.1:8377", "address for the web server in front")
	_ = flags.Parse(os.Args[2:])
	switch os.Args[1] {
	case "serve":
		s, err := newServer(*dir, time.Now)
		if err != nil {
			log.Fatal(err)
		}
		web := &http.Server{Addr: *listen, Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second,
			WriteTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8 << 10,
			ErrorLog: log.New(io.Discard, "", 0)} // its messages would hold addresses
		log.Fatal(web.ListenAndServe())
	case "nightly":
		if err := nightly(*dir, time.Now()); err != nil {
			log.Fatal(err)
		}
	case "invite":
		code, err := invite(*dir)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(code)
	case "count":
		fmt.Println(count(*dir))
	default:
		log.Fatal("unknown command")
	}
}
