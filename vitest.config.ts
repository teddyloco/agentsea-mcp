import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: [
      "packages/*/test/**/*.test.ts",
      "test/**/*.test.ts"
    ],
    testTimeout: 15000,
    hookTimeout: 15000,
    reporters: ["default"]
  }
});
