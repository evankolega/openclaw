import path from "node:path";
import fs from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolveChannelMediaMaxBytes, type OpenClawConfig } from "openclaw/plugin-sdk";
import { sendBlueBubblesAttachment } from "./attachments.js";
import { resolveBlueBubblesMessageId } from "./monitor.js";
import { getBlueBubblesRuntime } from "./runtime.js";
import { sendMessageBlueBubbles } from "./send.js";

const HTTP_URL_RE = /^https?:\/\//i;
const MB = 1024 * 1024;

/**
 * Securely reads a local media file with path traversal protection.
 * Uses built-in path validation to prevent access outside allowed directories.
 * 
 * @param localPath - Local file path to read
 * @returns File content as Buffer
 * @throws Error if path is unsafe or file cannot be read
 */
async function secureReadLocalMediaFile(localPath: string): Promise<Buffer> {
  // Normalize the path to prevent traversal attacks
  const normalizedPath = path.normalize(localPath);
  
  // Basic path traversal protection - reject paths with traversal sequences
  if (normalizedPath.includes('../') || normalizedPath.includes('..\\') || 
      normalizedPath.includes('/..') || normalizedPath.includes('\\..')) {
    console.warn(`[Security] Path traversal attempt blocked: ${localPath}`);
    throw new Error("Invalid file path - path traversal is not allowed");
  }
  
  // Check if path tries to access absolute paths outside expected directories  
  if (path.isAbsolute(normalizedPath)) {
    // For absolute paths, we need to ensure they're within a safe directory
    // Get user's home directory and only allow access to reasonable locations
    const os = await import("node:os");
    const homeDir = os.homedir();
    const allowedPaths = [
      path.join(homeDir, ".openclaw"),
      path.join(homeDir, "Downloads"),
      path.join(homeDir, "Documents"),
      path.join(homeDir, "Pictures"),
      path.join(homeDir, "Desktop"),
    ];
    
    const isInAllowedPath = allowedPaths.some(allowedPath => {
      try {
        const resolvedPath = path.resolve(normalizedPath);
        const resolvedAllowed = path.resolve(allowedPath);
        return resolvedPath.startsWith(resolvedAllowed + path.sep) || resolvedPath === resolvedAllowed;
      } catch {
        return false;
      }
    });
    
    if (!isInAllowedPath) {
      console.warn(`[Security] Absolute path outside allowed directories blocked: ${localPath}`);
      throw new Error("Invalid file path - access outside allowed directories is not permitted");
    }
  }
  
  // Additional validation: ensure resolved path doesn't escape via symlinks
  let realPath: string;
  try {
    realPath = await fs.realpath(normalizedPath);
  } catch (err: any) {
    if (err.code === 'ENOENT') {
      throw new Error(`Media file not found: ${path.basename(localPath)}`);
    }
    throw new Error(`Cannot access file: ${err.message}`);
  }
  
  // Re-check the real path after symlink resolution
  if (path.isAbsolute(realPath)) {
    const os = await import("node:os");
    const homeDir = os.homedir();
    const allowedPaths = [
      path.join(homeDir, ".openclaw"),
      path.join(homeDir, "Downloads"), 
      path.join(homeDir, "Documents"),
      path.join(homeDir, "Pictures"),
      path.join(homeDir, "Desktop"),
    ];
    
    const isRealPathSafe = allowedPaths.some(allowedPath => {
      try {
        const resolvedAllowed = path.resolve(allowedPath);
        return realPath.startsWith(resolvedAllowed + path.sep) || realPath === resolvedAllowed;
      } catch {
        return false;
      }
    });
    
    if (!isRealPathSafe) {
      console.warn(`[Security] Symlink escape attempt blocked: ${localPath} -> ${realPath}`);
      throw new Error("Invalid file path - symlink points outside allowed directories");
    }
  }
  
  // Read and return the file
  try {
    const data = await fs.readFile(realPath);
    return data;
  } catch (err: any) {
    if (err.code === 'ENOENT') {
      throw new Error(`Media file not found: ${path.basename(localPath)}`);
    }
    if (err.code === 'EACCES' || err.code === 'EPERM') {
      throw new Error(`Permission denied accessing file: ${path.basename(localPath)}`);
    }
    throw new Error(`Failed to read file: ${err.message}`);
  }
}

function assertMediaWithinLimit(sizeBytes: number, maxBytes?: number): void {
  if (typeof maxBytes !== "number" || maxBytes <= 0) {
    return;
  }
  if (sizeBytes <= maxBytes) {
    return;
  }
  const maxLabel = (maxBytes / MB).toFixed(0);
  const sizeLabel = (sizeBytes / MB).toFixed(2);
  throw new Error(`Media exceeds ${maxLabel}MB limit (got ${sizeLabel}MB)`);
}

function resolveLocalMediaPath(source: string): string {
  if (!source.startsWith("file://")) {
    return source;
  }
  try {
    return fileURLToPath(source);
  } catch {
    throw new Error(`Invalid file:// URL: ${source}`);
  }
}

function resolveFilenameFromSource(source?: string): string | undefined {
  if (!source) {
    return undefined;
  }
  if (source.startsWith("file://")) {
    try {
      return path.basename(fileURLToPath(source)) || undefined;
    } catch {
      return undefined;
    }
  }
  if (HTTP_URL_RE.test(source)) {
    try {
      return path.basename(new URL(source).pathname) || undefined;
    } catch {
      return undefined;
    }
  }
  const base = path.basename(source);
  return base || undefined;
}

export async function sendBlueBubblesMedia(params: {
  cfg: OpenClawConfig;
  to: string;
  mediaUrl?: string;
  mediaPath?: string;
  mediaBuffer?: Uint8Array;
  contentType?: string;
  filename?: string;
  caption?: string;
  replyToId?: string | null;
  accountId?: string;
  asVoice?: boolean;
}) {
  const {
    cfg,
    to,
    mediaUrl,
    mediaPath,
    mediaBuffer,
    contentType,
    filename,
    caption,
    replyToId,
    accountId,
    asVoice,
  } = params;
  const core = getBlueBubblesRuntime();
  const maxBytes = resolveChannelMediaMaxBytes({
    cfg,
    resolveChannelLimitMb: ({ cfg, accountId }) =>
      cfg.channels?.bluebubbles?.accounts?.[accountId]?.mediaMaxMb ??
      cfg.channels?.bluebubbles?.mediaMaxMb,
    accountId,
  });

  let buffer: Uint8Array;
  let resolvedContentType = contentType ?? undefined;
  let resolvedFilename = filename ?? undefined;

  if (mediaBuffer) {
    assertMediaWithinLimit(mediaBuffer.byteLength, maxBytes);
    buffer = mediaBuffer;
    if (!resolvedContentType) {
      const hint = mediaPath ?? mediaUrl;
      const detected = await core.media.detectMime({
        buffer: Buffer.isBuffer(mediaBuffer) ? mediaBuffer : Buffer.from(mediaBuffer),
        filePath: hint,
      });
      resolvedContentType = detected ?? undefined;
    }
    if (!resolvedFilename) {
      resolvedFilename = resolveFilenameFromSource(mediaPath ?? mediaUrl);
    }
  } else {
    const source = mediaPath ?? mediaUrl;
    if (!source) {
      throw new Error("BlueBubbles media delivery requires mediaUrl, mediaPath, or mediaBuffer.");
    }
    if (HTTP_URL_RE.test(source)) {
      const fetched = await core.channel.media.fetchRemoteMedia({
        url: source,
        maxBytes: typeof maxBytes === "number" && maxBytes > 0 ? maxBytes : undefined,
      });
      buffer = fetched.buffer;
      resolvedContentType = resolvedContentType ?? fetched.contentType ?? undefined;
      resolvedFilename = resolvedFilename ?? fetched.fileName;
    } else {
      const localPath = resolveLocalMediaPath(source);
      
      // Use secure file reading with path traversal protection
      const data = await secureReadLocalMediaFile(localPath);
      
      // Check file size limits after secure read
      assertMediaWithinLimit(data.byteLength, maxBytes);
      buffer = new Uint8Array(data);
      
      if (!resolvedContentType) {
        const detected = await core.media.detectMime({
          buffer: data,
          filePath: localPath,
        });
        resolvedContentType = detected ?? undefined;
      }
      if (!resolvedFilename) {
        resolvedFilename = resolveFilenameFromSource(localPath);
      }
    }
  }

  // Resolve short ID (e.g., "5") to full UUID
  const replyToMessageGuid = replyToId?.trim()
    ? resolveBlueBubblesMessageId(replyToId.trim(), { requireKnownShortId: true })
    : undefined;

  const attachmentResult = await sendBlueBubblesAttachment({
    to,
    buffer,
    filename: resolvedFilename ?? "attachment",
    contentType: resolvedContentType ?? undefined,
    replyToMessageGuid,
    asVoice,
    opts: {
      cfg,
      accountId,
    },
  });

  const trimmedCaption = caption?.trim();
  if (trimmedCaption) {
    await sendMessageBlueBubbles(to, trimmedCaption, {
      cfg,
      accountId,
      replyToMessageGuid,
    });
  }

  return attachmentResult;
}
