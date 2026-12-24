package platformai

import "testing"

// Servers in one's own network name a model by its repository, tag or folder.
func TestValidModel(t *testing.T) {
	for name, want := range map[string]bool{
		"org/model": true, "model:7b": true, "hf.example/org/model-GGUF:Q4_K_M": true, "/models/m": true, "@cf/vendor/name": true,
		"a/../b": false, "/../admin": false, "a b": false, "a\nb": false, "": false,
	} {
		if validModel(name) != want {
			t.Errorf("%q: want %v", name, want)
		}
	}
}
