/**
 * Defang URLs in display text so Cordon never renders a live, clickable attacker link:
 *   https://evil.example/login -> hxxps://evil[.]example/login
 * The backend already defangs every JSON response (app/core/defang.py); this is the frontend's
 * own second layer for any text it shows. Mirrors the backend's rules and is idempotent.
 */
const URL_CHARS = "[^\\s<>\"'`]+";
const PATTERN = new RegExp(
  "(\\b(?:https?|ftps?)://" + URL_CHARS + ")" +
    "|(\\b(?:hxxps?|fxps?)\\[?://\\]?" + URL_CHARS + ")" +
    "|((?<![\\w.\\-/@\\[])www\\." + URL_CHARS + ")" +
    "|((?<![\\w.\\-/@\\[\\]:])(?:[a-z0-9-]{1,63}\\.)+[a-z]{2,24}/[^\\s<>\"'`]*)",
  "gi",
);
const TRAILING = ".,;:!?)]}'\"";

function defangHost(host: string): string {
  return host.replace(/(?<!\[)\.(?!\])/g, "[.]");
}

function splitHost(rest: string): [string, string] {
  const m = /^[^/?#]*/.exec(rest);
  const end = m ? m[0].length : 0;
  return [rest.slice(0, end), rest.slice(end)];
}

export function defangText(text: string | null | undefined): string {
  if (!text) return text ?? "";
  return text.replace(PATTERN, (match, scheme, fanged) => {
    let end = match.length;
    while (end > 0 && TRAILING.includes(match[end - 1])) end -= 1;
    const body = match.slice(0, end);
    const tail = match.slice(end);
    if (!body) return match;
    if (scheme || fanged) {
      const idx = body.indexOf("://");
      if (idx < 0) return match;
      let s = body.slice(0, idx);
      const low = s.toLowerCase();
      if (low.startsWith("http")) s = "hxxp" + s.slice(4);
      else if (low.startsWith("ftp")) s = "fxp" + s.slice(3);
      const [host, path] = splitHost(body.slice(idx + 3));
      return s + "://" + defangHost(host) + path + tail;
    }
    const [host, path] = splitHost(body);
    return defangHost(host) + path + tail;
  });
}
