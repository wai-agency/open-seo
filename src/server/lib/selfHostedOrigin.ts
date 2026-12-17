import {
  SelfHostedAddressRejectedError,
  SelfHostedUnavailableError,
} from "@/server/lib/analyticsApiErrors";
import { normalizeAndValidateStartUrl } from "@/server/lib/audit/url-policy";
import { getOptionalEnvValue } from "@/server/lib/runtime-env";

/**
 * Operator-controlled allowlist of internal self-hosted analytics origins,
 * reachable only on the trusted Docker network. Comma-separated, one env var
 * per provider. An entry may be http(s) and use a private host (container
 * name), unlike every other self-hosted origin, which stays behind the
 * public-DNS/HTTPS SSRF screen below.
 */
const INTERNAL_ORIGIN_ENV: Partial<Record<string, string>> = {
  Umami: "UMAMI_INTERNAL_ORIGINS",
};

/**
 * Returns the canonical allowlisted origin when `input` exactly matches an
 * entry for `providerName`, otherwise null. Exact match only: no path, no
 * query, no userinfo, no redirect, and the returned origin is the operator's
 * fixed value — never a user-supplied variant.
 */
export async function allowedInternalOrigin(
  input: string,
  providerName: string,
): Promise<string | null> {
  const envName = INTERNAL_ORIGIN_ENV[providerName];
  if (!envName) return null;
  const raw = (await getOptionalEnvValue(envName))?.trim();
  if (!raw) return null;
  const target = input.trim().replace(/\/+$/, "");
  for (const entry of raw.split(",")) {
    const allowed = entry.trim();
    if (!allowed) continue;
    if (target !== allowed.replace(/\/+$/, "")) continue;
    try {
      const url = new URL(allowed);
      if (url.protocol === "http:" || url.protocol === "https:")
        return url.origin;
    } catch {
      /* malformed allowlist entry is ignored */
    }
  }
  return null;
}

/**
 * The origin of a self-hosted analytics instance a person entered, after the
 * same SSRF screen as any user-supplied URL, and its DNS must answer with
 * public addresses only: a lookup that fails or finds nothing refuses it,
 * since the API key would go there. It must be https, because the key
 * travels as a header. Screen it again before every request, since its DNS
 * can change after the connection is saved, send with publicFetch, and never
 * follow redirects. Returns an origin with no trailing slash.
 *
 * The one exception is an operator allowlisted internal origin (above), which
 * bypasses the public-DNS/HTTPS requirement and is fetched directly on the
 * trusted internal Docker network.
 */
export async function screenSelfHostedOrigin(
  input: string,
  providerName: string,
): Promise<string> {
  const internal = await allowedInternalOrigin(input, providerName);
  if (internal) return internal;
  // The Docker edition reaches user-supplied addresses through a gateway that
  // carries crawler GETs only.
  if (await getOptionalEnvValue("CRAWL_GATEWAY_URL"))
    throw new SelfHostedUnavailableError(providerName);
  let validated: string;
  try {
    validated = await normalizeAndValidateStartUrl(input, {
      requirePublicDns: true,
    });
  } catch {
    throw new SelfHostedAddressRejectedError(providerName);
  }
  const url = new URL(validated);
  if (url.protocol !== "https:")
    throw new SelfHostedAddressRejectedError(providerName);
  return url.origin;
}
