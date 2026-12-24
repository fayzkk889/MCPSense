package jsonpolicy

import (
	"encoding/json"
	"testing"
)

func TestPlain(t *testing.T) {
	for in, want := range map[string]string{
		"{ // a\n \"u\": \"http://x/*y*/\", /* b, } */ \"l\": [1, 2, ], }": `{"l":[1,2],"u":"http://x/*y*/"}`,
		`{"a":"q\"//z"}`: `{"a":"q\"//z"}`,
	} {
		var v interface{}
		if err := json.Unmarshal(Plain([]byte(in)), &v); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if got, _ := json.Marshal(v); string(got) != want {
			t.Errorf("%s: got %s", in, got)
		}
	}
	for _, in := range []string{"", "\"", "\"\\", "/", "/*", "/**", "//", ",]", "]"} {
		Plain([]byte(in)) // must not crash
	}
}
