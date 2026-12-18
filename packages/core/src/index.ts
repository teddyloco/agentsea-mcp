/**
 * Root barrel for @agentsea/mcp-gateway.
 * Owned exclusively by Coordinator (W-MERGE). Read-only for W01..W10.
 * During Wave 1, exports frozen contracts and SQLite base.
 * W-MERGE wires all 10 modules and createGateway() here after merging W01..W10.
 */

export * from "./contracts.js";
export * from "./store/sqlite.js";
