/**
 * Browser entrypoint for AgentSea MCP Console (/console).
 * Mounts the Preact SPA into #app with strict CSP compliance.
 */

import { App, createConsole, AgentSeaLogo, type ConsoleInstance, type ConsoleMountOptions, type ThemeMode } from "./app.js";
import { createApiClient, ApiError, type ApiClient } from "./api.js";
import { DICTIONARIES, DEFAULT_LOCALE, t, createTranslator, isSupportedLocale, assertSupportedLocale, type Locale, type I18nKey } from "./i18n.js";

export {
  App,
  AgentSeaLogo,
  createConsole,
  createApiClient,
  ApiError,
  DICTIONARIES,
  DEFAULT_LOCALE,
  t,
  createTranslator,
  isSupportedLocale,
  assertSupportedLocale,
  type ConsoleInstance,
  type ConsoleMountOptions,
  type ThemeMode,
  type ApiClient,
  type Locale,
  type I18nKey,
};

if (typeof document !== "undefined") {
  const root = document.getElementById("app");
  if (root) {
    createConsole({ target: root });
  }
}
