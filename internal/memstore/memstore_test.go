package memstore_test

import (
	"testing"

	"github.com/Pitaiya/ms-provider/internal/memstore"
	"github.com/Pitaiya/ms-provider/internal/provider"
	"github.com/Pitaiya/ms-provider/internal/storetest"
)

func TestStore(t *testing.T) {
	storetest.Run(t, func(*testing.T) provider.Store { return memstore.New() })
}
