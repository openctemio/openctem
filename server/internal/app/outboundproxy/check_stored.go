package outboundproxy

import (
	"encoding/json"

	"github.com/openctemio/openctem/server/pkg/crypto"
)

// CheckStored says in which state a server with this key would find the saved
// value: StateOK, StatePasswordsUnreadable or StateInvalid. It applies
// nothing.
func CheckStored(raw json.RawMessage, encryptor crypto.Encryptor) string {
	var st stored
	if err := json.Unmarshal(raw, &st); err != nil {
		return StateInvalid
	}
	_, state, _ := (&Service{encryptor: encryptor}).evaluate(st)
	return state
}
