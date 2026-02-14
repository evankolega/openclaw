/**
 * @fileoverview Anthropic API Payload Logging with Security Sanitization
 * 
 * This module provides logging functionality for Anthropic API payloads,
 * with comprehensive security sanitization to prevent CWE-532 vulnerabilities
 * (Insertion of Sensitive Information into Log File).
 * 
 * SECURITY FEATURES:
 * - Automatic sanitization of API keys, secrets, and tokens
 * - PII detection and redaction (SSN, credit cards, phone numbers)
 * - Sensitive field filtering (passwords, credentials, session keys)
 * - Content truncation to prevent log bloat
 * - Production environment protection (forces minimum sanitization level)
 * 
 * CONFIGURATION:
 * - OPENCLAW_ANTHROPIC_PAYLOAD_LOG=true/false - Enable/disable logging
 * - PAYLOAD_LOG_SANITIZATION_LEVEL=none|minimal|standard|paranoid
 * - PAYLOAD_LOG_MAX_CONTENT_LENGTH=10000 - Max content length
 * - NODE_ENV=production - Forces minimum STANDARD sanitization
 * 
 * WARNING: Setting PAYLOAD_LOG_SANITIZATION_LEVEL=none in production is
 * blocked by default. This module is designed to be secure by default.
 * 
 * @see https://cwe.mitre.org/data/definitions/532.html
 */

import type { AgentMessage, StreamFn } from "@mariozechner/pi-agent-core";
import type { Api, Model } from "@mariozechner/pi-ai";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { resolveStateDir } from "../config/paths.js";
import { createSubsystemLogger } from "../logging/subsystem.js";
import { resolveUserPath } from "../utils.js";
import { parseBooleanValue } from "../utils/boolean.js";
import { 
  PayloadSanitizer, 
  SanitizationLevel,
  type SanitizationResult,
  buildConfigFromEnv 
} from "./payload-sanitizer.js";

type PayloadLogStage = "request" | "usage";

type PayloadLogEvent = {
  ts: string;
  stage: PayloadLogStage;
  runId?: string;
  sessionId?: string;
  sessionKey?: string;  // SECURITY NOTE: This field is now sanitized to remove auth tokens
  provider?: string;
  modelId?: string;
  modelApi?: string | null;
  workspaceDir?: string;
  payload?: unknown;    // SECURITY NOTE: This field is now sanitized before logging
  usage?: Record<string, unknown>;
  error?: string;
  payloadDigest?: string;
  // New security fields
  sanitizationLevel?: SanitizationLevel;
  redactionCount?: number;
  detectedSensitiveTypes?: string[];
  sanitizationWarnings?: string[];
};

type PayloadLogConfig = {
  enabled: boolean;
  filePath: string;
  sanitizer: PayloadSanitizer;
};

type PayloadLogWriter = {
  filePath: string;
  write: (line: string) => void;
};

const writers = new Map<string, PayloadLogWriter>();
const log = createSubsystemLogger("agent/anthropic-payload");

/**
 * Security warning banner displayed when payload logging is enabled.
 */
const SECURITY_WARNING = `
================================================================================
⚠️  ANTHROPIC PAYLOAD LOGGING IS ENABLED
================================================================================
Payload logging is active. While this system sanitizes sensitive data,
logging API payloads can still pose security risks:

1. Sanitization is not perfect - novel secret formats may not be detected
2. Business-sensitive information may still be logged
3. Large payloads can consume significant disk space
4. Log files should be secured and rotated appropriately

Current sanitization level: %LEVEL%

For production use, ensure:
- Log files are stored securely with appropriate permissions
- Log rotation is configured to prevent disk exhaustion  
- Access to log files is restricted and audited
- Logs are not transmitted to insecure locations

To disable logging: Set OPENCLAW_ANTHROPIC_PAYLOAD_LOG=false
================================================================================
`;

function resolvePayloadLogConfig(env: NodeJS.ProcessEnv): PayloadLogConfig {
  const enabled = parseBooleanValue(env.OPENCLAW_ANTHROPIC_PAYLOAD_LOG) ?? false;
  const fileOverride = env.OPENCLAW_ANTHROPIC_PAYLOAD_LOG_FILE?.trim();
  const filePath = fileOverride
    ? resolveUserPath(fileOverride)
    : path.join(resolveStateDir(env), "logs", "anthropic-payload.jsonl");
  
  // Initialize sanitizer with environment-based configuration
  const sanitizer = new PayloadSanitizer(buildConfigFromEnv());
  
  // Display security warning when logging is enabled
  if (enabled) {
    const warning = SECURITY_WARNING.replace('%LEVEL%', sanitizer.getLevel());
    log.warn(warning);
    
    // Extra warning for risky sanitization levels
    if (sanitizer.getLevel() === SanitizationLevel.NONE) {
      log.error(
        'CRITICAL SECURITY WARNING: Sanitization is DISABLED! ' +
        'Sensitive data WILL be logged in plaintext. ' +
        'This is EXTREMELY DANGEROUS and should NEVER be used in production.'
      );
    } else if (sanitizer.getLevel() === SanitizationLevel.MINIMAL) {
      log.warn(
        'WARNING: Using MINIMAL sanitization level. ' +
        'PII and some sensitive data may still be logged. ' +
        'Consider using STANDARD or PARANOID level for better protection.'
      );
    }
  }
  
  return { enabled, filePath, sanitizer };
}

function getWriter(filePath: string): PayloadLogWriter {
  const existing = writers.get(filePath);
  if (existing) {
    return existing;
  }

  const dir = path.dirname(filePath);
  const ready = fs.mkdir(dir, { recursive: true }).catch(() => undefined);
  let queue = Promise.resolve();

  const writer: PayloadLogWriter = {
    filePath,
    write: (line: string) => {
      queue = queue
        .then(() => ready)
        .then(() => fs.appendFile(filePath, line, "utf8"))
        .catch(() => undefined);
    },
  };

  writers.set(filePath, writer);
  return writer;
}

function safeJsonStringify(value: unknown): string | null {
  try {
    return JSON.stringify(value, (_key, val) => {
      if (typeof val === "bigint") {
        return val.toString();
      }
      if (typeof val === "function") {
        return "[Function]";
      }
      if (val instanceof Error) {
        return { name: val.name, message: val.message, stack: val.stack };
      }
      if (val instanceof Uint8Array) {
        return { type: "Uint8Array", data: Buffer.from(val).toString("base64") };
      }
      return val;
    });
  } catch {
    return null;
  }
}

function formatError(error: unknown): string | undefined {
  if (error instanceof Error) {
    return error.message;
  }
  if (typeof error === "string") {
    return error;
  }
  if (typeof error === "number" || typeof error === "boolean" || typeof error === "bigint") {
    return String(error);
  }
  if (error && typeof error === "object") {
    return safeJsonStringify(error) ?? "unknown error";
  }
  return undefined;
}

/**
 * Generate a safe session identifier for logging.
 * 
 * SECURITY NOTE: This function extracts ONLY a session identifier,
 * NOT authentication tokens or credentials. If the sessionKey contains
 * sensitive auth data, it is sanitized/redacted.
 */
function getSafeSessionKey(sessionKey: string | undefined, sanitizer: PayloadSanitizer): string | undefined {
  if (!sessionKey) {
    return undefined;
  }
  
  // Sanitize the session key to remove any embedded auth tokens
  const result = sanitizer.sanitize(sessionKey);
  const sanitized = result.sanitized as string;
  
  // If the sanitized result is different, it contained sensitive data
  if (sanitized !== sessionKey && result.redactionCount > 0) {
    log.warn(`Session key contained sensitive data and was sanitized (${result.detectedTypes.join(', ')})`);
  }
  
  return sanitized;
}

function digest(value: unknown): string | undefined {
  const serialized = safeJsonStringify(value);
  if (!serialized) {
    return undefined;
  }
  return crypto.createHash("sha256").update(serialized).digest("hex");
}

function isAnthropicModel(model: Model<Api> | undefined | null): boolean {
  return (model as { api?: unknown })?.api === "anthropic-messages";
}

function findLastAssistantUsage(messages: AgentMessage[]): Record<string, unknown> | null {
  for (let i = messages.length - 1; i >= 0; i -= 1) {
    const msg = messages[i] as { role?: unknown; usage?: unknown };
    if (msg?.role === "assistant" && msg.usage && typeof msg.usage === "object") {
      return msg.usage as Record<string, unknown>;
    }
  }
  return null;
}

export type AnthropicPayloadLogger = {
  enabled: true;
  wrapStreamFn: (streamFn: StreamFn) => StreamFn;
  recordUsage: (messages: AgentMessage[], error?: unknown) => void;
};

export function createAnthropicPayloadLogger(params: {
  env?: NodeJS.ProcessEnv;
  runId?: string;
  sessionId?: string;
  sessionKey?: string;
  provider?: string;
  modelId?: string;
  modelApi?: string | null;
  workspaceDir?: string;
}): AnthropicPayloadLogger | null {
  const env = params.env ?? process.env;
  const cfg = resolvePayloadLogConfig(env);
  if (!cfg.enabled) {
    return null;
  }

  const writer = getWriter(cfg.filePath);
  
  // SECURITY: Sanitize sessionKey to remove any embedded auth tokens
  const safeSessionKey = getSafeSessionKey(params.sessionKey, cfg.sanitizer);
  
  const base: Omit<PayloadLogEvent, "ts" | "stage"> = {
    runId: params.runId,
    sessionId: params.sessionId,
    sessionKey: safeSessionKey,  // Now sanitized
    provider: params.provider,
    modelId: params.modelId,
    modelApi: params.modelApi,
    workspaceDir: params.workspaceDir,
  };

  const record = (event: PayloadLogEvent) => {
    const line = safeJsonStringify(event);
    if (!line) {
      return;
    }
    writer.write(`${line}\n`);
  };

  const wrapStreamFn: AnthropicPayloadLogger["wrapStreamFn"] = (streamFn) => {
    const wrapped: StreamFn = (model, context, options) => {
      if (!isAnthropicModel(model)) {
        return streamFn(model, context, options);
      }
      const nextOnPayload = (payload: unknown) => {
        // SECURITY: Sanitize payload before logging
        const sanitizationResult = cfg.sanitizer.sanitize(payload);
        
        record({
          ...base,
          ts: new Date().toISOString(),
          stage: "request",
          payload: sanitizationResult.sanitized,
          payloadDigest: digest(sanitizationResult.sanitized), // Digest sanitized payload, not original
          sanitizationLevel: cfg.sanitizer.getLevel(),
          redactionCount: sanitizationResult.redactionCount,
          detectedSensitiveTypes: sanitizationResult.detectedTypes,
          sanitizationWarnings: sanitizationResult.warnings.length > 0 ? sanitizationResult.warnings : undefined,
        });
        options?.onPayload?.(payload);
      };
      return streamFn(model, context, {
        ...options,
        onPayload: nextOnPayload,
      });
    };
    return wrapped;
  };

  const recordUsage: AnthropicPayloadLogger["recordUsage"] = (messages, error) => {
    const usage = findLastAssistantUsage(messages);
    const errorMessage = formatError(error);
    
    // SECURITY: Sanitize usage data and error message
    let sanitizedUsage: unknown = undefined;
    let usageSanitizationResult: SanitizationResult | undefined;
    
    if (usage) {
      usageSanitizationResult = cfg.sanitizer.sanitize(usage);
      sanitizedUsage = usageSanitizationResult.sanitized;
    }
    
    let sanitizedError: string | undefined = errorMessage;
    let errorSanitizationResult: SanitizationResult | undefined;
    
    if (errorMessage) {
      errorSanitizationResult = cfg.sanitizer.sanitize(errorMessage);
      sanitizedError = errorSanitizationResult.sanitized as string;
    }
    
    if (!usage && !errorMessage) {
      return;
    }
    
    // Combine sanitization results
    const totalRedactionCount = (usageSanitizationResult?.redactionCount || 0) + 
                               (errorSanitizationResult?.redactionCount || 0);
    const allDetectedTypes = [
      ...(usageSanitizationResult?.detectedTypes || []),
      ...(errorSanitizationResult?.detectedTypes || [])
    ];
    const allWarnings = [
      ...(usageSanitizationResult?.warnings || []),
      ...(errorSanitizationResult?.warnings || [])
    ];
    
    record({
      ...base,
      ts: new Date().toISOString(),
      stage: "usage",
      usage: sanitizedUsage,
      error: sanitizedError,
      sanitizationLevel: cfg.sanitizer.getLevel(),
      redactionCount: totalRedactionCount,
      detectedSensitiveTypes: allDetectedTypes.length > 0 ? allDetectedTypes : undefined,
      sanitizationWarnings: allWarnings.length > 0 ? allWarnings : undefined,
    });
    
    // SECURITY: Also sanitize the separate info log
    log.info("anthropic usage", {
      runId: params.runId,
      sessionId: params.sessionId,
      usage: sanitizedUsage, // Use sanitized usage data here too
    });
  };

  log.info("anthropic payload logger enabled", { filePath: writer.filePath });
  return { enabled: true, wrapStreamFn, recordUsage };
}
