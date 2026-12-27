// Command training-server receives the training data that users of Karamazov agreed to share.
//
//	training-server serve   -data DIR   take reports on 127.0.0.1, behind a web server that does HTTPS
//	training-server nightly -data DIR   move finished days to the archive, apply deletions, drop what is a year old
//	                                    -confirm-deletions: also when more routers than usual asked for it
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
	newPerWide     = 50 // and from the 256 or 65,536 ranges around it, which one owner can have
	newPerDay      = 500
	askedPerRange  = 100 // messages an hour from one address range
	openPerRange   = 8   // requests of one address range that are being read
	openPerWide    = 64  // and of the ranges around it
	openAtMost     = 1024
	maxRouters     = 200_000  // more than newPerDay can fill before the first ones are forgotten
	maxDayBytes    = 64 << 20 // about 8,000 full reports, and 23 GB in a year
	minFree        = 1 << 30  // left for the other programs of the server
	keepDays       = 365
	keepDeleted    = keepDays + 35 // by then no copy that was tidied can hold a row of the router
	fewDeletions   = 5             // in a week; more than this and a tenth of all routers needs a yes
	heldDays       = 14            // after that they are applied: a false alarm must not keep what a user wants deleted
	dayLayout      = "2006-01-02"
)

type routerID [16]byte

type router struct {
	secret   [32]byte // its fingerprint
	counter  uint32
	first    uint32 // day of the first message
	lastHour uint32 // hour of the last report
	known    bool
	deleted  bool // then only the number and first, the day of the deletion, are kept
}

func (r router) lastDay() uint32 { return max(r.first, r.lastHour/24) }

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

// The registry is a file that only grows; the last entry of a router counts. It is made small again at each start and
// every day, without the routers that were not heard of for a year.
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
		if r.deleted { // up to 2.7.0 the rest was kept as well
			r = router{first: r.lastDay(), deleted: true}
		}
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
	dir  string
	now  func() time.Time
	free func() uint64 // bytes left on the disk

	mu       sync.Mutex
	routers  map[routerID]router
	registry *os.File
	day      string
	fresh    map[netip.Prefix]int // new routers today, in memory only
	freshAll int
	hour     int64
	asked    map[netip.Prefix]int // messages this hour, in memory only

	door    sync.Mutex
	open    map[netip.Prefix]int // requests that are being read, in memory only
	openAll int
}

func newServer(dir string, now func() time.Time) (*server, error) {
	for _, d := range []string{"state", "incoming"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o750); err != nil {
			return nil, err
		}
	}
	routers, err := loadRegistry(filepath.Join(dir, "state", "registry"))
	if err != nil {
		return nil, err
	}
	s := &server{dir: dir, now: now, free: func() uint64 { return freeBytes(dir) }, routers: routers,
		open: map[netip.Prefix]int{}, asked: map[netip.Prefix]int{}}
	if err := s.compact(); err != nil {
		return nil, err
	}
	// Half a record at the end, from a power cut, would hide everything written after it.
	days, _ := filepath.Glob(filepath.Join(dir, "incoming", "2*"))
	for _, day := range days {
		size, whole, err := wholeRecords(day)
		if err == nil && whole < size {
			err = os.Truncate(day, whole)
		}
		if err != nil {
			return nil, err
		}
	}
	return s, nil
}

// compact forgets the routers that were not heard of for a year, whose reports are gone, and writes the registry anew.
func (s *server) compact() error {
	today := s.now().Unix() / 86400
	var all []byte
	for id, r := range s.routers {
		if today-int64(r.lastDay()) > keepDays {
			delete(s.routers, id)
			continue
		}
		all = append(all, r.encode(id)...)
	}
	path := filepath.Join(s.dir, "state", "registry")
	if err := writeFile(path, all, 0o600); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if s.registry != nil {
		s.registry.Close()
	}
	s.registry = f
	return nil
}

// turnDay begins a new day when it is one. The caller holds the lock.
func (s *server) turnDay() error {
	day := s.now().UTC().Format(dayLayout)
	if day == s.day {
		return nil
	}
	first := s.day == ""
	s.day, s.fresh, s.freshAll = day, map[netip.Prefix]int{}, 0
	if first { // newServer has just done it
		return nil
	}
	return s.compact()
}

// wholeRecords gives back the size of a day and of the whole records in it, without holding them in memory.
func wholeRecords(path string) (size, whole int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, 0, err
	}
	size = info.Size()
	for in, head := bufio.NewReader(f), make([]byte, 4); size-whole >= recordHead; {
		if _, err := io.ReadFull(in, head); err != nil {
			return 0, 0, err
		}
		n := int64(binary.BigEndian.Uint32(head)) + 4
		if n < recordHead || n > size-whole {
			break
		}
		if _, err := in.Discard(int(n - 4)); err != nil {
			return 0, 0, err
		}
		whole += n
	}
	return size, whole, nil
}

// addressRange is what one provider customer usually has. It is used for the limits and never stored.
func addressRange(r *http.Request) (netip.Prefix, error) {
	// The web server in front adds the address it saw at the end; whatever stands before it came from outside.
	list := r.Header.Values("X-Forwarded-For")
	if len(list) == 0 {
		return netip.Prefix{}, errors.New("not from the web server in front")
	}
	last := list[len(list)-1]
	addr, err := netip.ParseAddr(strings.TrimSpace(last[strings.LastIndex(last, ",")+1:]))
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.Prefix(24)
	}
	return addr.Prefix(48)
}

// around is what one owner of many ranges can have.
func around(from netip.Prefix) netip.Prefix {
	bits := 32
	if from.Addr().Is4() {
		bits = 16
	}
	wide, _ := from.Addr().Prefix(bits)
	return wide
}

// enter counts a request before its body is read, so that nobody can hold all places with bodies that never end.
func (s *server) enter(from netip.Prefix) bool {
	s.door.Lock()
	defer s.door.Unlock()
	if s.openAll >= openAtMost || s.open[from] >= openPerRange || s.open[around(from)] >= openPerWide {
		return false
	}
	s.openAll++
	s.open[from]++
	s.open[around(from)]++
	return true
}

func (s *server) leave(from netip.Prefix) {
	s.door.Lock()
	defer s.door.Unlock()
	s.openAll--
	for _, p := range []netip.Prefix{from, around(from)} {
		if s.open[p]--; s.open[p] <= 0 {
			delete(s.open, p)
		}
	}
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/message" || r.Method != http.MethodPost {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	from, err := addressRange(r)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !s.enter(from) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer s.leave(from)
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
	if err := s.turnDay(); err != nil {
		log.Printf("registry not made small: %v", err) // the old one goes on
	}
	if hour != s.hour {
		s.hour, s.asked = hour, map[netip.Prefix]int{}
	}
	if s.asked[from]++; s.asked[from] > askedPerRange {
		return http.StatusTooManyRequests
	}

	r, seen := s.routers[id]
	if kind == kindDelete && (!seen || r.deleted) {
		return http.StatusNoContent // nothing of it is here
	}
	if r.deleted {
		return http.StatusForbidden
	}
	if seen && subtle.ConstantTimeCompare(r.secret[:], secret[:]) != 1 {
		return http.StatusForbidden
	}
	// A router that went back to an older backup counts from there. That must not keep it from deleting.
	if seen && counter <= r.counter && kind != kindDelete {
		return http.StatusForbidden
	}
	invited, again := "", false
	if kind == kindJoin {
		if invited, again = s.invitation(body); invited == "" || again && !r.known {
			return http.StatusForbidden
		}
	}
	if !seen {
		if len(s.routers) >= maxRouters || kind != kindJoin && (s.fresh[from] >= newPerRange ||
			s.fresh[around(from)] >= newPerWide || s.freshAll >= newPerDay) {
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
		err = s.store(id, r, kindDelete, nil)
		r = router{first: uint32(hour / 24), deleted: true}
	case kindJoin:
		if again { // the answer to the first message was lost on its way
			break
		}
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
		s.fresh[around(from)]++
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
	if kind == kindReport { // a deletion is always taken
		if info, err := os.Stat(path); err == nil && info.Size() > maxDayBytes {
			return errors.New("the file of this day is full")
		}
		if s.free() < minFree {
			return errors.New("the disk is nearly full")
		}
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

// invitation gives back the fingerprint of a code, or nothing, and whether it was used before.
func (s *server) invitation(code []byte) (string, bool) {
	h := hash(code)
	open, err := lines(filepath.Join(s.dir, "invites"))
	used, err2 := lines(filepath.Join(s.dir, "state", "used"))
	if err = errors.Join(err, err2); err != nil {
		log.Printf("invitation not checked: %v", err)
		return "", false
	}
	if !open[h] {
		return "", false
	}
	return h, used[h]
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

// deletion is a line of the lists "deleted" and "held": number, day and whether the archive had rows of the router.
type deletion struct {
	day  string
	rows bool
}

// deletions reads such a list. Up to 2.7.0 a line had the number only; its time begins now.
func deletions(path, today string) (map[string]deletion, error) {
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	out := map[string]deletion{}
	for _, line := range strings.Split(string(raw), "\n") {
		switch part := strings.Fields(line); len(part) {
		case 0:
		case 1:
			out[part[0]] = deletion{day: today}
		default:
			out[part[0]] = deletion{day: part[1], rows: len(part) > 2}
		}
	}
	return out, nil
}

// writeDeletions leaves out what is so old that no copy can hold a row of the router.
func writeDeletions(path string, all map[string]deletion, oldest string) error {
	var text []string
	for id, d := range all {
		if d.day < oldest {
			continue
		}
		line := id + " " + d.day
		if d.rows {
			line += " rows"
		}
		text = append(text, line+"\n")
	}
	sort.Strings(text)
	return writeFile(path, []byte(strings.Join(text, "")), 0o640)
}

// archived is every router with rows in the archive.
func archived(archive string) (map[string]bool, error) {
	out := map[string]bool{}
	files, _ := filepath.Glob(filepath.Join(archive, "2*"))
	for _, path := range files {
		if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
			continue // the loop at the end of nightly reports it
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		for _, r := range records(raw) {
			out[hex.EncodeToString(r.id[:])] = true
		}
	}
	return out, nil
}

// nightly runs as another user than the server, so a server that was broken into cannot change earlier days. It could
// still ask for the deletion of every router. So when many ask within a week, their rows stay for two weeks, in which someone can look.
func nightly(dir string, now time.Time, confirmed bool) error {
	incoming, archive := filepath.Join(dir, "incoming"), filepath.Join(dir, "archive")
	if err := os.MkdirAll(archive, 0o750); err != nil {
		return err
	}
	before := func(days int) string { return now.UTC().AddDate(0, 0, -days).Format(dayLayout) }
	today, oldest := before(0), before(keepDays)
	list, err := os.ReadDir(incoming)
	if err != nil {
		return err
	}
	gone, err := deletions(filepath.Join(archive, "deleted"), today)
	held, err2 := deletions(filepath.Join(archive, "held"), today)
	have, err3 := archived(archive)
	if err := errors.Join(err, err2, err3); err != nil {
		return err
	}
	var days []string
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
			id := hex.EncodeToString(r.id[:])
			if _, done := gone[id]; r.kind != kindDelete || done {
				continue
			}
			if _, waits := held[id]; !waits {
				held[id] = deletion{day: today, rows: have[id]}
			}
		}
		if day < today {
			days = append(days, day)
		}
	}
	routers, asked, week := len(have), 0, before(7)
	for _, d := range gone {
		if d.rows && d.day > week {
			routers++
			asked++
		}
	}
	for _, d := range held {
		if d.rows {
			asked++
		}
	}
	var many error
	limit := max(fewDeletions, routers/10)
	for id, d := range held {
		if d.rows && asked > limit && !confirmed && d.day > before(heldDays) {
			continue
		}
		gone[id] = deletion{day: today, rows: d.rows}
		delete(held, id)
	}
	if len(held) > 0 {
		many = fmt.Errorf("DELETIONS HELD: %d of %d routers in the archive asked for deletion within a week, more than %d. "+
			"The rows of %d are kept for 14 days, or until you say that this is right: training-server nightly -confirm-deletions (see README)",
			asked, routers, limit, len(held))
	}
	// The deletions are written down before a day is moved, so that a failure below cannot lose one.
	if err := errors.Join(writeDeletions(filepath.Join(archive, "deleted"), gone, before(keepDeleted)),
		writeDeletions(filepath.Join(archive, "held"), held, before(keepDeleted))); err != nil {
		return err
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
			if _, deleted := gone[hex.EncodeToString(r.id[:])]; !deleted {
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
	return errors.Join(writeFile(filepath.Join(archive, "SHA256SUMS"), []byte(strings.Join(sums, "\n")+"\n"), 0o440), many)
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
	confirmed := flags.Bool("confirm-deletions", false, "with nightly: apply the deletions that were held")
	_ = flags.Parse(os.Args[2:])
	switch os.Args[1] {
	case "serve":
		s, err := newServer(*dir, time.Now)
		if err != nil {
			log.Fatal(err)
		}
		web := &http.Server{Addr: *listen, Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
			WriteTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8 << 10,
			ErrorLog: log.New(io.Discard, "", 0)} // its messages would hold addresses
		go func() { // without a message for a year, the routers are forgotten all the same
			for range time.Tick(time.Hour) {
				s.mu.Lock()
				if err := s.turnDay(); err != nil {
					log.Printf("registry not made small: %v", err)
				}
				s.mu.Unlock()
			}
		}()
		log.Fatal(web.ListenAndServe())
	case "nightly":
		if err := nightly(*dir, time.Now(), *confirmed); err != nil {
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
