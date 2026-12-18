/**
 * Configuration barrel for @agentsea/mcp-gateway.
 */

import type { GatewayConfig } from "../contracts.js";
import { parseEnvConfig, type EnvSource } from "./env.js";
import { validateConfig, type ValidateConfigOptions } from "./validate.js";

export {
  DEFAULT_CONFIG_VALUES,
  parseBooleanEnv,
  parseCsvList,
  parseEnvConfig,
  parseIntEnv,
  type EnvSource,
  type RawEnvConfig,
} from "./env.js";

export {
  ConfigValidationError,
  createDevTestVaultKeyring,
  decodeVaultKeyMaterial,
  isLoopbackHost,
  validateConfig,
  type ConfigValidationIssue,
  type ValidateConfigOptions,
} from "./validate.js";

export type CreateConfigOptions = ValidateConfigOptions;

/**
 * Parse and strictly validate gateway configuration from an environment mapping.
 * Fails closed with `ConfigValidationError` on any missing or unsafe setting.
 */
export function createConfig(
  env: EnvSource = process.env,
  options: CreateConfigOptions = {}
): GatewayConfig {
  const raw = parseEnvConfig(env);
  return validateConfig(raw, options);
}
