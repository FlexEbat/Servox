import { expect, test } from "vitest";
import { errorText, t } from "./ru";

test("selects the fallback per call and preserves unknown placeholders and codes", () => {
  expect(t("other", "error.field_required")).toBe("Заполните поле «{field}»");
  expect(errorText("ru", "name_required")).toBe("Заполните поле «name»");
  expect(errorText("other", "name_required", "Имя")).toBe(
    "Заполните поле «Имя»",
  );
  expect(errorText("ru", "count_out_of_range")).toBe(
    "Значение поля «count» вне допустимого диапазона",
  );
  expect(errorText("ru", "forbidden")).toBe(t("ru", "error.forbidden"));
  expect(errorText("ru", "unlisted")).toBe("error.unlisted");
});
