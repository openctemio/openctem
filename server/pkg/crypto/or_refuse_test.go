package crypto

import (
	"errors"
	"testing"
)

func TestOrRefuse(t *testing.T) {
	e := OrRefuse(nil)
	if out, err := e.EncryptString("secret"); !errors.Is(err, ErrNoEncryptor) || out != "" {
		t.Fatalf("encrypt without an encryptor: %q %v", out, err)
	}
	if out, err := e.DecryptString("secret"); !errors.Is(err, ErrNoEncryptor) || out != "" {
		t.Fatalf("decrypt without an encryptor: %q %v", out, err)
	}
	if IsNoOp(e) {
		t.Fatal("the refusing encryptor reports as no-op")
	}
	if dev := OrRefuse(NewNoOpEncryptor()); !IsNoOp(dev) {
		t.Fatal("an explicit no-op encryptor (development) was replaced")
	}
}
