package memstore_test

import (
	"testing"

	"github.com/Pitaiya/ms-provider/internal/memstore"
	"github.com/Pitaiya/ms-provider/internal/storetest"
)

func TestAccounts(t *testing.T) {
	storetest.RunAccounts(t, func(*testing.T) storetest.Both { return memstore.New() })
}
