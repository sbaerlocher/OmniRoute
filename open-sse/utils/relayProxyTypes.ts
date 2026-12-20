// Relay proxy types. These do NOT go through an HTTP/SOCKS dispatcher —
// the caller wraps the upstream URL with buildRelayHeaders() and fetches the
// relay endpoint directly. Keep this set as the single source of truth so
// every dispatch decision stays in sync when a new relay backend lands.
export const RELAY_TYPES: ReadonlySet<string> = new Set(["vercel", "deno", "cloudflare"]);

export function isRelayType(type: string | undefined | null): boolean {
  return typeof type === "string" && RELAY_TYPES.has(type);
}

// Standard Fluid compute ceiling on Pro/Enterprise. Vercel enforces the
// deployment's actual plan limit, including the shorter Hobby deadline.
export const VERCEL_RELAY_MAX_MS = 800_000;

// Client capability: the caller follows a relay-returned redirect hop by hop.
// New relay scripts only switch to `redirect: "manual"` when this header is
// present. An older relay ignores its meaning and forwards it upstream, while
// an older OmniRoute sends no header, so an updated relay never returns a 3xx
// to a client that would follow it directly from the app host.
export const RELAY_REDIRECT_HEADER = "x-relay-redirect";
export const RELAY_REDIRECT_MANUAL = "manual";
