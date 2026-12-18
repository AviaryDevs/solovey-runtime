package tlschecks

import (
	"crypto/rand"
	"encoding/json"
	"math/big"
	random "math/rand/v2"
)

// ClientTLS is the pair of serving and client options used to generate a
// client template. It does not resolve certificates or grant delivery rights.
type ClientTLS struct {
	Server json.RawMessage
	Client json.RawMessage
}

// RealityShortID chooses an advertised short ID. The caller supplies a
// nonempty list from the serving options.
func RealityShortID(values []any) any {
	if len(values) == 0 {
		return nil
	}
	index, err := rand.Int(rand.Reader, big.NewInt(int64(len(values))))
	if err != nil {
		return values[random.IntN(len(values))]
	}
	return values[index.Int64()]
}
