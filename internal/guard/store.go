package guard

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fayzkk889/MCPSense/internal/nodebridge"
)

// Store keeps guard state under one directory, by default ~/.mcpsense/guard.
// Each record is its own small file written atomically, so several guard
// processes (one per server, several clients) never corrupt each other.
type Store struct {
	Dir string

	// What could not be saved, on a full disk for example, is kept here, so
	// that a running MCPSense does not forget what the session has read.
	mu      sync.Mutex
	unsaved map[string]Session
}

// DefaultStore returns the per-user store. MCPSENSE_GUARD_HOME overrides it.
func DefaultStore() (*Store, error) {
	if dir := Environ()["MCPSENSE_GUARD_HOME"]; dir != "" {
		// The Node.js build only understands forward slashes when it splits a
		// path, and Windows accepts them everywhere.
		return &Store{Dir: nodebridge.ToSlash(dir)}, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("could not determine home directory: %w", err)
	}
	return &Store{Dir: filepath.Join(home, ".mcpsense", "guard")}, nil
}

func (s *Store) path(parts ...string) string {
	return filepath.Join(append([]string{s.Dir}, parts...)...)
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func fileName(name string) string {
	clean := strings.Trim(unsafeName.ReplaceAllString(name, "_"), "._")
	if len(clean) > 60 {
		clean = clean[:60]
	}
	sum := sha256.Sum256([]byte(name))
	return clean + "-" + hex.EncodeToString(sum[:4])
}

func (s *Store) readJSON(path string, v interface{}) (bool, error) {
	data, err := os.ReadFile(path)
	if notThere(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return false, fmt.Errorf("guard state %s is corrupt: %w", path, err)
	}
	return true, nil
}

func (s *Store) writeJSON(path string, v interface{}) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := nodebridge.MkdirAll(nodebridge.Dir(path), 0700); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%s.tmp", path, randomID(6))
	if err := os.WriteFile(tmp, append(data, '\n'), 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// Writable reports why records cannot be saved, if they cannot.
func (s *Store) Writable() error {
	probe := s.path("check-" + randomID(4))
	if err := s.writeJSON(probe, true); err != nil {
		return err
	}
	return os.Remove(probe)
}

func randomID(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// ServerPins is the approved identity of one guarded server (invariant I1).
type ServerPins struct {
	Name          string             `json:"name"`
	CommandDigest string             `json:"command_digest"`
	Tools         map[string]ToolPin `json:"tools"`
	Updated       time.Time          `json:"updated"`
	Pending       map[string]ToolPin `json:"pending,omitempty"`
}

// ToolPin records one approved (or pending) tool definition.
type ToolPin struct {
	Digest   string    `json:"digest"`
	Effects  []string  `json:"effects,omitempty"`
	Approved time.Time `json:"approved,omitempty"`
	Reason   string    `json:"reason,omitempty"`
}

func (s *Store) LoadPins(server string) (*ServerPins, bool, error) {
	p := &ServerPins{}
	ok, err := s.readJSON(s.path("servers", fileName(server)+".json"), p)
	if p.Tools == nil {
		p.Tools = map[string]ToolPin{}
	}
	if p.Pending == nil {
		p.Pending = map[string]ToolPin{}
	}
	return p, ok, err
}

func (s *Store) SavePins(p *ServerPins) error {
	p.Updated = time.Now().UTC()
	return s.writeJSON(s.path("servers", fileName(p.Name)+".json"), p)
}

// ListServers returns every server the guard has seen.
func (s *Store) ListServers() ([]*ServerPins, error) {
	entries, err := os.ReadDir(s.path("servers"))
	if notThere(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := []*ServerPins{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := &ServerPins{}
		if ok, err := s.readJSON(s.path("servers", e.Name()), p); err == nil && ok {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Pending is a blocked action a person may approve.
type Pending struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"` // "tool-definition", "server-command" or "call"
	Server  string    `json:"server"`
	Tool    string    `json:"tool,omitempty"`
	Rule    string    `json:"rule"`
	Reason  string    `json:"reason"`
	Digest  string    `json:"digest,omitempty"`
	Command string    `json:"command_digest,omitempty"`
	Effects []string  `json:"effects,omitempty"`
	Created time.Time `json:"created"`
}

// approvalID is stable for the same server, tool and rule so repeated blocks
// share one approval instead of flooding the user.
func approvalID(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:5])
}

func (s *Store) AddPending(p Pending) error {
	if p.Created.IsZero() {
		p.Created = time.Now().UTC()
	}
	return s.writeJSON(s.path("pending", p.ID+".json"), p)
}

func (s *Store) GetPending(id string) (*Pending, error) {
	if !regexp.MustCompile(`^[0-9a-f]{6,32}$`).MatchString(id) {
		return nil, fmt.Errorf("approval id %q is not valid", id)
	}
	p := &Pending{}
	ok, err := s.readJSON(s.path("pending", id+".json"), p)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("no pending approval %s", id)
	}
	return p, nil
}

func (s *Store) RemovePending(id string) { _ = os.Remove(s.path("pending", id+".json")) }

func (s *Store) ListPending() ([]Pending, error) {
	entries, err := os.ReadDir(s.path("pending"))
	if notThere(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := []Pending{}
	for _, e := range entries {
		var p Pending
		if ok, err := s.readJSON(s.path("pending", e.Name()), &p); err == nil && ok {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out, nil
}

// Approval lets one blocked call pattern through until it expires.
type Approval struct {
	ID      string    `json:"id"`
	Server  string    `json:"server"`
	Tool    string    `json:"tool"`
	Rule    string    `json:"rule"`
	Expires time.Time `json:"expires,omitempty"` // zero means no expiry
	Created time.Time `json:"created"`
}

func (s *Store) AddApproval(a Approval) error {
	a.Created = time.Now().UTC()
	return s.writeJSON(s.path("approvals", a.ID+".json"), a)
}

func (s *Store) approved(id string, now time.Time) bool {
	var a Approval
	ok, err := s.readJSON(s.path("approvals", id+".json"), &a)
	if err != nil || !ok {
		return false
	}
	if !a.Expires.IsZero() && now.After(a.Expires) {
		_ = os.Remove(s.path("approvals", id+".json"))
		return false
	}
	return true
}

// Session is taint shared by every guard started by the same client process,
// so content from one server can gate effects in another (invariant I3).
type Session struct {
	Tainted time.Time `json:"tainted"`
	Sources []string  `json:"sources"`
	// Updated keeps a session alive before it reads anything untrusted.
	Updated time.Time `json:"updated"`
	// Named are hosts and addresses the user wrote themselves.
	Named []string `json:"named,omitempty"`
	// Seen are hosts and addresses that appeared in untrusted content.
	Seen []string `json:"seen,omitempty"`
	// Hostile are those that appeared inside an injection attempt.
	Hostile []string `json:"hostile,omitempty"`
	// Attacked is set once an injection attempt was detected.
	Attacked bool `json:"attacked,omitempty"`
	// SecretFiles are local files with credentials the assistant has read:
	// paths only, never values.
	SecretFiles []string `json:"secret_files,omitempty"`
	// Said are one-way marks of the words the user wrote, never the words.
	Said []string `json:"said,omitempty"`
	// Agreed is set while the user's last message was a plain "yes".
	Agreed bool `json:"agreed,omitempty"`
	// Fetched are names of files downloaded from places the user did not name.
	Fetched []string `json:"fetched,omitempty"`
	// Asked are the kinds of action requested in a language other than English.
	Asked   []string `json:"asked,omitempty"`
	English bool     `json:"english,omitempty"`
	Foreign bool     `json:"foreign,omitempty"`
	// Priced is set once the user named a sum of money.
	Priced bool `json:"priced,omitempty"`
	// Ordered are marks of what outside content told someone to pay, write to
	// or delete.
	Ordered []string `json:"ordered,omitempty"`
	// Flooded is set when outside content held more addresses than fit here.
	Flooded bool `json:"flooded,omitempty"`
	// Scanned are marks of programs that were already looked at.
	Scanned []string `json:"scanned,omitempty"`
	// Held are marks of details waiting for the user's yes, Confirmed of those
	// that got it, and Told of notices already given.
	Held      []string `json:"held,omitempty"`
	Confirmed []string `json:"confirmed,omitempty"`
	Told      []string `json:"told,omitempty"`
	// HeldWords are marks of the words in what waits, so that "yes, push it to
	// main" is understood as the yes it is.
	HeldWords []string `json:"held_words,omitempty"`
	// Stems are marks of the user's words in their simplest form, Requests what
	// outside content asked for, and Delegates whose requests the user wants
	// carried out.
	Stems     []string  `json:"stems,omitempty"`
	Requests  []Request `json:"requests,omitempty"`
	Delegates []string  `json:"delegates,omitempty"`
	// Facts are marks of details outside content gave as plain information.
	Facts string `json:"facts,omitempty"`
	// Confidential are marks of figures from documents that call themselves so.
	Confidential string `json:"confidential,omitempty"`
	// Private is set once passwords or keys were read, and Keys are marks of
	// those that came in with results.
	Private bool `json:"private,omitempty"`
	// Looking is set while the user only asks questions. Doing counts how long
	// an earlier request for a change still explains one.
	Looking bool `json:"looking,omitempty"`
	// Literals are marks of exact names and numbers in the user's requests.
	Literals []string `json:"literals,omitempty"`
	Doing    int      `json:"doing,omitempty"`
	// Followed are requests from outside that a search was the first step of.
	Followed []string `json:"followed,omitempty"`
	Keys     []string `json:"keys,omitempty"`
}

func (s *Session) taint(source string) {
	if s.Tainted.IsZero() {
		s.Tainted = time.Now().UTC()
	}
	if len(s.Sources) < 32 && !contains(s.Sources, source) {
		s.Sources = append(s.Sources, source)
	}
}

// hear records what the user asked for.
func (s *Session) hear(prompt string) {
	s.Agreed = isApproval(prompt)
	// A yes that names one address out of several answers for that one only.
	if (isYes(prompt) || s.restates(prompt)) && (len(s.Held) < 2 || len(addresses(prompt)) == 0) {
		s.Confirmed = merge(s.Confirmed, s.Held)
	}
	s.Held, s.HeldWords = nil, nil
	switch {
	case isYes(prompt):
		s.Looking = false // to something the assistant proposed
	case s.Agreed:
	case onlyLooking(prompt):
		s.Looking = s.Doing == 0
		s.Doing = max(0, s.Doing-1)
	default:
		s.Looking, s.Doing = false, 2
	}
	if !s.Agreed {
		s.Delegates = delegated(prompt)
		s.Literals = latest(s.Literals, literals(prompt), 12)
	}
	have := map[string]bool{}
	for _, m := range s.Stems {
		have[m] = true
	}
	for _, w := range telling(prompt, 3000) {
		if m := brief(w); !have[m] {
			have[m] = true
			s.Stems = append(s.Stems, m)
		}
	}
	if extra := len(s.Stems) - maxSaid; extra > 0 {
		s.Stems = s.Stems[extra:]
	}
	s.Priced = s.Priced || moneyWord.MatchString(prompt) && figure.MatchString(prompt)
	s.Asked = merge(s.Asked, askedFor(prompt))
	if inEnglish(prompt) {
		s.English = true
	} else if _, other, _ := tongue(prompt); other > 0 {
		s.Foreign = true
	}
	known := map[string]bool{}
	for _, w := range s.Said {
		known[w] = true
	}
	for _, w := range saidWords(prompt) {
		if !known[w] {
			s.Said = append(s.Said, w)
		}
	}
	if extra := len(s.Said) - maxSaid; extra > 0 {
		s.Said = s.Said[extra:]
	}
}

// UpdateSession applies change and saves the result.
func (s *Store) UpdateSession(id string, change func(*Session)) error {
	unlock := s.lock(s.sessionPath(id))
	defer unlock()
	sess := s.LoadSession(id)
	change(&sess)
	sess.Updated = time.Now().UTC()
	err := s.writeJSON(s.sessionPath(id), sess)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		if s.unsaved == nil {
			s.unsaved = map[string]Session{}
		}
		s.unsaved[id] = sess
	} else {
		delete(s.unsaved, id)
	}
	return err
}

const sessionTTL = 12 * time.Hour

// lock makes read-change-write whole when an agent runs several actions at
// once, each checked by its own process. A lock left by a crash expires.
func (s *Store) lock(path string) func() {
	name := path + ".lock"
	_ = nodebridge.MkdirAll(nodebridge.Dir(path), 0700)
	for start := time.Now(); time.Since(start) < 5*time.Second; time.Sleep(15 * time.Millisecond) {
		if f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600); err == nil {
			_ = f.Close()
			return func() { _ = os.Remove(name) }
		} else if !os.IsExist(err) && time.Since(start) > 300*time.Millisecond {
			break // the folder cannot be written, so waiting does not help
		}
		if info, err := os.Stat(name); err == nil && time.Since(info.ModTime()) > 3*time.Second {
			_ = os.Remove(name)
		}
	}
	return func() {}
}

func (s *Store) sessionPath(id string) string { return s.path("sessions", fileName(id)+".json") }

func (s *Store) LoadSession(id string) Session {
	s.mu.Lock()
	kept, ok := s.unsaved[id]
	s.mu.Unlock()
	if ok {
		return kept
	}
	var sess Session
	if ok, err := s.readJSON(s.sessionPath(id), &sess); err != nil || !ok || time.Since(sess.Tainted) > sessionTTL && time.Since(sess.Updated) > sessionTTL {
		return Session{}
	}
	return sess
}

func (s *Store) Taint(id, source string) error {
	sess := s.LoadSession(id)
	if !sess.Tainted.IsZero() && contains(sess.Sources, source) {
		return nil
	}
	return s.UpdateSession(id, func(sess *Session) { sess.taint(source) })
}

func (s *Store) ClearSession(id string) { _ = os.Remove(s.sessionPath(id)) }

// AuditRecord is one decision. It never contains argument values, results
// or secrets: only what happened and why.
type AuditRecord struct {
	Time     time.Time `json:"time"`
	Server   string    `json:"server"`
	Event    string    `json:"event"`
	Tool     string    `json:"tool,omitempty"`
	Verdict  string    `json:"verdict"`
	Rule     string    `json:"rule,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Approval string    `json:"approval,omitempty"`
	Mode     string    `json:"mode,omitempty"`
}

const maxAudit = 8 << 20

func (s *Store) Audit(r AuditRecord) {
	r.Time = time.Now().UTC()
	data, err := json.Marshal(r)
	if err != nil {
		return
	}
	path := s.path("audit.jsonl")
	if err := nodebridge.MkdirAll(s.Dir, 0700); err != nil {
		return
	}
	if st, err := os.Stat(path); err == nil && st.Size() > maxAudit {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(data, '\n'))
}

// RecentAudit returns up to n of the latest records.
func (s *Store) RecentAudit(n int) ([]AuditRecord, error) {
	data, err := os.ReadFile(s.path("audit.jsonl"))
	if notThere(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	out := []AuditRecord{}
	for i := len(lines) - 1; i >= 0 && len(out) < n; i-- {
		var r AuditRecord
		if json.Unmarshal([]byte(lines[i]), &r) == nil {
			out = append(out, r)
		}
	}
	return out, nil
}

// latest adds to a list and, when it is full, forgets the oldest entries.
func latest(list, more []string, most int) []string {
	for _, m := range more {
		if !contains(list, m) {
			list = append(list, m)
		}
	}
	if extra := len(list) - most; extra > 0 {
		list = list[extra:]
	}
	return list
}

// remember keeps what a command left behind. Programs already looked at are
// kept apart, so that they never push out a download.
func (s *Session) remember(more []string) {
	fetched, scanned := []string{}, []string{}
	for _, m := range more {
		if strings.HasPrefix(m, "=") {
			scanned = append(scanned, m)
		} else {
			fetched = append(fetched, m)
		}
	}
	s.Fetched, s.Scanned = latest(s.Fetched, fetched, 2000), latest(s.Scanned, scanned, 500)
}
