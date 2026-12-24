package auth

import (
	"servox/internal/store"
	"testing"
)

func TestInventoryStorageErrorsUseClosedResponses(t *testing.T) {
	for _, c := range []struct {
		err         error
		status      int
		code, field string
	}{
		{store.ErrInventoryNotFound, 404, "not_found", ""}, {store.ErrInventoryNameTaken, 409, "name_taken", "name"}, {store.ErrInventoryGroup, 400, "group_id_invalid", "group_id"}, {store.ErrInventoryConflict, 409, "conflict_state", ""}, {store.ErrInventoryBusy, 409, "server_busy", ""}, {store.ErrInventoryJumpInUse, 409, "jump_in_use", ""}, {store.ErrInventoryConfirmation, 400, "confirmation_required", "confirm_name"}, {&store.InventoryValidation{Code: "host_invalid"}, 400, "host_invalid", "host"},
	} {
		f := MapError(c.err)
		if f.Status != c.status || f.Code != c.code || f.Field != c.field {
			t.Fatal("incorrect inventory error", f.Code)
		}
	}
}
