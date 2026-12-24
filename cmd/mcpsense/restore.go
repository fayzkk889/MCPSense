package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"

	"github.com/fayzkk889/MCPSense/internal/nodebridge"
	"github.com/fayzkk889/MCPSense/internal/utils"
	"github.com/pelletier/go-toml/v2"
)

// removing is set while uninstalling. That must also work from npx when the
// installed copy is already gone, because it writes no path of its own.
var removing bool

const savedPrefix = ".mcpsense-original-"

// saved is the file name pattern for the untouched copy of one settings file.
func saved(path string) string { return savedPrefix + nodebridge.Base(path) + "-*" }

var earlierSaved = regexp.MustCompile("^" + regexp.QuoteMeta(savedPrefix) + "[0-9]+$") // up to 0.6.0, without the file's name

// mentionsUs is false for a file MCPSense certainly has nothing in.
func mentionsUs(data []byte) bool {
	return bytes.Contains(data, []byte("mcpsense")) || bytes.Contains(data, []byte("guard"))
}

// settled reads settings without the empty parts that mean nothing.
func settled(path string, data []byte) (map[string]interface{}, bool) {
	document := map[string]interface{}{}
	if len(bytes.TrimSpace(data)) == 0 {
		return document, true
	}
	if strings.HasSuffix(path, ".toml") {
		if toml.Unmarshal(data, &document) != nil {
			return nil, false
		}
	} else {
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.UseNumber()
		if !json.Valid(data) || decoder.Decode(&document) != nil {
			return nil, false
		}
	}
	dropEmpty(document)
	return document, true
}

func dropEmpty(m map[string]interface{}) {
	for key, value := range m {
		switch v := value.(type) {
		case map[string]interface{}:
			dropEmpty(v)
			if len(v) == 0 {
				delete(m, key)
			}
		case []interface{}:
			if len(v) == 0 {
				delete(m, key)
			}
		}
	}
}

// putBack finishes removing MCPSense from one settings file. If the user
// changed nothing since installing, the file becomes exactly what it was,
// or disappears if MCPSense created it, and our copies of it go too. If they
// did change it, their file stays, and so does the copy from before MCPSense.
// It returns the copies that stay, so that the user can be told.
func putBack(path string, extra map[string]interface{}) (stay []string) {
	now, err := utils.ReadBounded(path, maxMCPConfig)
	if err != nil {
		return
	}
	current, ok := settled(path, now)
	if !ok {
		return
	}
	dir := nodebridge.Dir(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	own := strings.TrimSuffix(saved(path), "*")
	var original string
	var newest int64
	ours, unsure := []string{}, false
	before := []string{} // copies without anything of MCPSense in them
	for _, e := range entries {
		named, earlier := strings.HasPrefix(e.Name(), own), earlierSaved.MatchString(e.Name())
		if !named && !earlier || !e.Type().IsRegular() {
			continue
		}
		copied := filepath.Join(dir, e.Name())
		data, err := utils.ReadBounded(copied, maxMCPConfig)
		if err != nil {
			continue
		}
		was, ok := settled(path, data)
		if !ok {
			continue // the copy of another file in this folder
		}
		if len(was) == 0 && !named {
			unsure = true // it could be the copy of another file
			continue
		}
		info, err := e.Info()
		if err != nil || !reflect.DeepEqual(was, current) {
			if named && mentionsUs(data) { // a step in between
				ours = append(ours, copied)
			} else if named {
				before = append(before, copied)
			}
			continue
		}
		ours = append(ours, copied)
		if t := info.ModTime().UnixNano(); original == "" || t >= newest {
			original, newest = copied, t
		}
	}
	switch {
	case original != "":
		if os.Rename(original, path) != nil {
			return
		}
	case !unsure && created(current, extra):
		if os.Remove(path) != nil {
			return
		}
	case len(before) == 0:
		return ours
	}
	for _, copied := range ours {
		if copied != original {
			_ = os.Remove(copied)
		}
	}
	return before
}

// created reports settings that hold nothing but what a new file needed.
func created(current, extra map[string]interface{}) bool {
	for key, value := range current {
		if want, ok := extra[key]; !ok || !reflect.DeepEqual(want, value) {
			return false
		}
	}
	return true
}
