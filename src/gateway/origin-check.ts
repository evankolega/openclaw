import { isLoopbackHost } from "./net.js";

type OriginCheckResult = { ok: true } | { ok: false; reason: string };

function normalizeHostHeader(hostHeader?: string): string {
  return (hostHeader ?? "").trim().toLowerCase();
}

function resolveHostName(hostHeader?: string): string {
  const host = normalizeHostHeader(hostHeader);
  if (!host) {
    return "";
  }
  if (host.startsWith("[")) {
    const end = host.indexOf("]");
    if (end !== -1) {
      return host.slice(1, end);
    }
  }
  const [name] = host.split(":");
  return name ?? "";
}

function parseOrigin(
  originRaw?: string,
): { origin: string; host: string; hostname: string } | null {
  const trimmed = (originRaw ?? "").trim();
  if (!trimmed || trimmed === "null") {
    return null;
  }
  try {
    const url = new URL(trimmed);
    return {
      origin: url.origin.toLowerCase(),
      host: url.host.toLowerCase(),
      hostname: url.hostname.toLowerCase(),
    };
  } catch {
    return null;
  }
}

/**
 * Normalizes host header to origin-like formats for comparison.
 * Since host header doesn't include protocol, we try both HTTP and HTTPS
 * and handle default port normalization.
 */
function hostToOrigin(hostHeader: string): string[] {
  const host = normalizeHostHeader(hostHeader);
  if (!host) {
    return [];
  }
  
  // Parse hostname and port
  let hostname, port;
  if (host.startsWith("[")) {
    // IPv6 with brackets
    const end = host.indexOf("]");
    if (end === -1) return [];
    hostname = host.slice(1, end);
    port = host.slice(end + 1).replace(/^:/, "") || "";
  } else {
    const parts = host.split(":");
    hostname = parts[0];
    port = parts[1] || "";
  }
  
  const origins = [];
  
  // HTTP variants
  if (port === "80" || port === "") {
    origins.push(`http://${hostname}`);
  }
  if (port && port !== "80") {
    origins.push(`http://${hostname}:${port}`);
  }
  
  // HTTPS variants  
  if (port === "443" || port === "") {
    origins.push(`https://${hostname}`);
  }
  if (port && port !== "443") {
    origins.push(`https://${hostname}:${port}`);
  }
  
  return origins;
}

export function checkBrowserOrigin(params: {
  requestHost?: string;
  origin?: string;
  allowedOrigins?: string[];
}): OriginCheckResult {
  const parsedOrigin = parseOrigin(params.origin);
  if (!parsedOrigin) {
    return { ok: false, reason: "origin missing or invalid" };
  }

  // Check explicit allowlist first
  const allowlist = (params.allowedOrigins ?? [])
    .map((value) => value.trim().toLowerCase())
    .filter(Boolean);
  if (allowlist.includes(parsedOrigin.origin)) {
    return { ok: true };
  }

  // Check exact same-origin match
  const requestHost = normalizeHostHeader(params.requestHost);
  if (requestHost) {
    const expectedOrigins = hostToOrigin(requestHost);
    if (expectedOrigins.includes(parsedOrigin.origin)) {
      return { ok: true };
    }
  }

  // SECURITY FIX: Remove blanket loopback-to-loopback allowance
  // Previous vulnerable code:
  // if (isLoopbackHost(parsedOrigin.hostname) && isLoopbackHost(requestHostname)) {
  //   return { ok: true };
  // }
  // 
  // This was a CWE-346 vulnerability that allowed any loopback address
  // to connect to any other loopback address without validation.
  // Now all cross-origin access must be explicitly configured.

  // Provide helpful error message for local development scenarios
  const requestHostname = resolveHostName(requestHost);
  const isOriginLoopback = isLoopbackHost(parsedOrigin.hostname);
  const isRequestLoopback = isLoopbackHost(requestHostname);
  
  let reason = "origin not allowed";
  if (isOriginLoopback && isRequestLoopback) {
    reason = `origin not allowed (for local development, add '${parsedOrigin.origin}' to allowedOrigins configuration)`;
  }

  return { ok: false, reason };
}

/**
 * Convenience function for development: creates an allowedOrigins array
 * with common local development origins for the specified ports.
 * 
 * This is a helper to simplify development configuration. In production,
 * always specify exact allowed origins instead of using this helper.
 * 
 * @param ports - Array of ports to generate origins for (default: [3000, 5173, 8080])
 * @returns Array of local development origins (localhost and 127.0.0.1 for each port)
 * 
 * @example
 * ```typescript
 * // In development config
 * const config = {
 *   gateway: {
 *     controlUi: {
 *       allowedOrigins: getCommonDevOrigins([5173, 3000])
 *     }
 *   }
 * }
 * ```
 */
export function getCommonDevOrigins(ports: number[] = [3000, 5173, 8080]): string[] {
  const origins: string[] = [];
  
  for (const port of ports) {
    origins.push(`http://localhost:${port}`);
    origins.push(`http://127.0.0.1:${port}`);
  }
  
  return origins;
}
