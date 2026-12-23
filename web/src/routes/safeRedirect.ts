export function safeRedirect(raw: unknown, fallback = "/"): string {
  if (
    typeof raw !== "string" ||
    !raw.startsWith("/") ||
    raw.startsWith("//") ||
    Array.from(raw).length > 2048 ||
    /[\\\p{Cc}]/u.test(raw)
  )
    return fallback;
  const url = new URL(raw, "https://servox.invalid");
  if (url.origin !== "https://servox.invalid" || url.pathname.startsWith("//"))
    return fallback;
  return url.pathname + url.search;
}
