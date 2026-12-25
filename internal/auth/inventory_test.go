package auth

import (
	"errors"
	"servox/internal/store"
	"testing"
)

func TestUnknownCatalogOperationIsNeverADestructiveFallback(t *testing.T) {
	if InventoryRole("catalog.unknown") != "" {
		t.Fatal("unregistered inventory role")
	}
	if _, e := (&Service{}).inventory(nil, access{}, "catalog.unknown", Input{}); !errors.Is(e, store.ErrInventoryNotFound) {
		t.Fatal(e)
	}
}
