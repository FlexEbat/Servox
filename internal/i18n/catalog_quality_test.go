package i18n

import "testing"

func TestPerRequestLocaleAndErrorFallbacks(t *testing.T) {
	for _, tc := range []struct{ loc, code, field, want string }{
		{"ru", "name_required", "", "Заполните поле «name»"},
		{"missing", "description_too_long", "Детали", "Значение поля «Детали» слишком длинное"},
		{"ru", "count_out_of_range", "", "Значение поля «count» вне допустимого диапазона"},
		{"ru", "name_invalid", "", "Некорректное значение поля «name»"},
		{"ru", "unlisted", "", "error.unlisted"},
	} {
		if got := Error(tc.loc, tc.code, tc.field); got != tc.want {
			t.Errorf("Error(%q,%q,%q)=%q; want %q", tc.loc, tc.code, tc.field, got, tc.want)
		}
	}
	if got := T("ru", "error.field_required", nil); got != "Заполните поле «{field}»" {
		t.Fatal(got)
	}
}
