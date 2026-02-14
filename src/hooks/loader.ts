/**
 * Dynamic loader for hook handlers
 *
 * Loads hook handlers from external modules based on configuration
 * and from directory-based discovery (bundled, managed, workspace)
 * 
 * SECURITY: This module implements secure path validation to prevent
 * CWE-94 (Code Injection) vulnerabilities in dynamic module loading.
 */

import path from "node:path";
import { pathToFileURL } from "node:url";
import type { OpenClawConfig } from "../config/config.js";
import type { InternalHookHandler } from "./internal-hooks.js";
import { resolveHookConfig } from "./config.js";
import { shouldIncludeHook } from "./config.js";
import { registerInternalHook } from "./internal-hooks.js";
import { loadWorkspaceHookEntries } from "./workspace.js";
import {
  validateModulePath,
  validateExtraHooksDir,
  PathValidationError,
  getErrorDescription,
  type ValidatedModulePath,
} from "./security.js";
import { resolveBundledHooksDir } from "./bundled-dir.js";
import { CONFIG_DIR } from "../utils.js";

/**
 * Builds the list of allowed base directories for hook loading.
 * This creates the security boundary for dynamic module loading.
 * 
 * @param cfg - OpenClaw configuration
 * @param workspaceDir - Workspace directory for hook discovery
 * @returns Array of validated allowed directories
 */
function buildAllowedBaseDirs(cfg: OpenClawConfig, workspaceDir: string): string[] {
  const allowedDirs: string[] = [];

  // Always allow bundled hooks directory
  try {
    const bundledDir = resolveBundledHooksDir();
    if (bundledDir) {
      allowedDirs.push(bundledDir);
    }
  } catch {
    // bundled dir not found - continue without it
  }

  // Always allow managed hooks directory
  const managedHooksDir = path.join(CONFIG_DIR, "hooks");
  allowedDirs.push(managedHooksDir);

  // Allow workspace hooks directory
  if (workspaceDir) {
    const workspaceHooksDir = path.join(workspaceDir, "hooks");
    allowedDirs.push(workspaceHooksDir);
  }

  // Validate and add extra directories from config
  const extraDirs = cfg.hooks?.internal?.load?.extraDirs ?? [];
  for (const extraDir of extraDirs) {
    if (typeof extraDir === "string" && extraDir.trim()) {
      const validation = validateExtraHooksDir(extraDir.trim());
      if (validation.valid) {
        allowedDirs.push(validation.path);
      } else {
        console.warn(
          `[security] Rejected invalid extra hooks directory: ${getErrorDescription(validation.reason)}`
        );
      }
    }
  }

  return allowedDirs;
}

/**
 * Securely imports a hook module after path validation.
 * 
 * @param handlerPath - Path to the handler module (will be validated)
 * @param allowedBaseDirs - List of allowed base directories
 * @param hookName - Name of the hook (for logging)
 * @returns The imported module or throws an error
 */
async function secureImportHookModule(
  handlerPath: string,
  allowedBaseDirs: string[],
  hookName: string,
): Promise<Record<string, unknown>> {
  // SECURITY: Validate path before dynamic import
  const validation = validateModulePath(handlerPath, {
    allowedBaseDirs,
    resolveSymlinks: true,
  });

  if (!validation.valid) {
    const errorMsg = `Invalid hook path for '${hookName}': ${getErrorDescription(validation.reason)}`;
    console.error(`[security] ${errorMsg}`);
    throw new Error(errorMsg);
  }

  // Path is validated - safe to import with cache busting
  const url = pathToFileURL(validation.path).href;
  const cacheBustedUrl = `${url}?t=${Date.now()}`;
  
  try {
    return (await import(cacheBustedUrl)) as Record<string, unknown>;
  } catch (error) {
    throw new Error(
      `Failed to import hook module '${hookName}': ${error instanceof Error ? error.message : String(error)}`
    );
  }
}

/**
 * Load and register all hook handlers
=======
 *
 * Loads hooks from both:
 * 1. Directory-based discovery (bundled, managed, workspace)
 * 2. Legacy config handlers (backwards compatibility)
 *
 * @param cfg - OpenClaw configuration
 * @param workspaceDir - Workspace directory for hook discovery
 * @returns Number of handlers successfully loaded
 *
 * @example
 * ```ts
 * const config = await loadConfig();
 * const workspaceDir = resolveAgentWorkspaceDir(config, agentId);
 * const count = await loadInternalHooks(config, workspaceDir);
 * console.log(`Loaded ${count} hook handlers`);
 * ```
 */
export async function loadInternalHooks(
  cfg: OpenClawConfig,
  workspaceDir: string,
): Promise<number> {
  // Check if hooks are enabled
  if (!cfg.hooks?.internal?.enabled) {
    return 0;
  }

  let loadedCount = 0;

  // 1. Load hooks from directories (new system)
  try {
    // Build allowed directories for security validation
    const allowedBaseDirs = buildAllowedBaseDirs(cfg, workspaceDir);
    const hookEntries = loadWorkspaceHookEntries(workspaceDir, { config: cfg });

    // Filter by eligibility
    const eligible = hookEntries.filter((entry) => shouldIncludeHook({ entry, config: cfg }));

    for (const entry of eligible) {
      const hookConfig = resolveHookConfig(cfg, entry.hook.name);

      // Skip if explicitly disabled in config
      if (hookConfig?.enabled === false) {
        continue;
      }

      try {
        // SECURITY: Use secure import with path validation
        const mod = await secureImportHookModule(
          entry.hook.handlerPath,
          allowedBaseDirs,
          entry.hook.name,
        );

        // Get handler function (default or named export)
        const exportName = entry.metadata?.export ?? "default";
        const handler = mod[exportName];

        if (typeof handler !== "function") {
          console.error(
            `Hook error: Handler '${exportName}' from ${entry.hook.name} is not a function`,
          );
          continue;
        }

        // Register for all events listed in metadata
        const events = entry.metadata?.events ?? [];
        if (events.length === 0) {
          console.warn(`Hook warning: Hook '${entry.hook.name}' has no events defined in metadata`);
          continue;
        }

        for (const event of events) {
          registerInternalHook(event, handler as InternalHookHandler);
        }

        console.log(
          `Registered hook: ${entry.hook.name} -> ${events.join(", ")}${exportName !== "default" ? ` (export: ${exportName})` : ""}`,
        );
        loadedCount++;
      } catch (err) {
        console.error(
          `Failed to load hook ${entry.hook.name}:`,
          err instanceof Error ? err.message : String(err),
        );
      }
    }
  } catch (err) {
    console.error(
      "Failed to load directory-based hooks:",
      err instanceof Error ? err.message : String(err),
    );
  }

  // 2. Load legacy config handlers (backwards compatibility)
  const handlers = cfg.hooks.internal.handlers ?? [];
  if (handlers.length > 0) {
    // Reuse the same allowed directories for consistency
    const allowedBaseDirs = buildAllowedBaseDirs(cfg, workspaceDir);
    
    for (const handlerConfig of handlers) {
      try {
        // Resolve module path (absolute or relative to managed hooks dir)
        const modulePath = path.isAbsolute(handlerConfig.module)
          ? handlerConfig.module
          : path.join(CONFIG_DIR, "hooks", handlerConfig.module);

        // SECURITY: Use secure import with path validation
        const mod = await secureImportHookModule(
          modulePath,
          allowedBaseDirs,
          `legacy-${handlerConfig.event}`,
        );

      // Get the handler function
      const exportName = handlerConfig.export ?? "default";
      const handler = mod[exportName];

      if (typeof handler !== "function") {
        console.error(`Hook error: Handler '${exportName}' from legacy config is not a function`);
        continue;
      }

      // Register the handler
      registerInternalHook(handlerConfig.event, handler as InternalHookHandler);
      console.log(
        `Registered hook (legacy): ${handlerConfig.event} -> ${path.basename(handlerConfig.module)}${exportName !== "default" ? `#${exportName}` : ""}`,
      );
      loadedCount++;
    } catch (err) {
      console.error(
        `Failed to load legacy hook handler from ${path.basename(handlerConfig.module)}:`,
        err instanceof Error ? err.message : String(err),
      );
    }
  }

  return loadedCount;
}
