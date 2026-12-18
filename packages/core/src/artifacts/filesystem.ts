/**
 * Tenant-rooted filesystem artifact storage with strict path-traversal and
 * symlink protection (`resolve` containment, `lstat`, `realpath`, `O_NOFOLLOW`,
 * and atomic temp-file rename writes).
 */

import { randomBytes } from "node:crypto";
import { constants as fsConstants, mkdirSync, realpathSync } from "node:fs";
import { lstat, mkdir, open, realpath, rename, unlink } from "node:fs/promises";
import { resolve, sep } from "node:path";
import { GatewayError, type TenantId } from "../contracts.js";

const SAFE_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export interface FilesystemStoreConfig {
  artifactsDir: string;
}

export interface FilesystemArtifactStore {
  readonly rootDir: string;
  resolveSafePath(tenantId: TenantId, artifactId: string): string;
  write(tenantId: TenantId, artifactId: string, bytes: Uint8Array): Promise<{ storageKey: string; path: string }>;
  read(tenantId: TenantId, artifactId: string): Promise<Uint8Array | null>;
  delete(tenantId: TenantId, artifactId: string): Promise<{ deleted: boolean }>;
  exists(tenantId: TenantId, artifactId: string): Promise<boolean>;
}

/**
 * Strictly validate a single path segment (tenantId or artifactId) against
 * traversal (`..`), path separators, null bytes, leading dots, and control chars.
 */
export function assertSafePathSegment(segment: string, label: string): string {
  if (typeof segment !== "string" || segment.length === 0) {
    throw new GatewayError("BAD_REQUEST", `Invalid ${label}: must be a non-empty string`);
  }
  if (
    segment.includes("\0") ||
    segment.includes("/") ||
    segment.includes("\\") ||
    segment === "." ||
    segment === ".." ||
    segment.includes("..")
  ) {
    throw new GatewayError("BAD_REQUEST", `Path traversal rejected in ${label}`);
  }
  if (!SAFE_SEGMENT_RE.test(segment)) {
    throw new GatewayError(
      "BAD_REQUEST",
      `Invalid ${label}: contains disallowed characters`
    );
  }
  return segment;
}

function isErrnoException(err: unknown): err is NodeJS.ErrnoException {
  return err instanceof Error && typeof (err as NodeJS.ErrnoException).code === "string";
}

function isStrictlyInside(parentDir: string, candidatePath: string): boolean {
  const prefix = parentDir.endsWith(sep) ? parentDir : `${parentDir}${sep}`;
  return candidatePath.startsWith(prefix);
}

export function createFilesystemStore(config: FilesystemStoreConfig): FilesystemArtifactStore {
  if (typeof config.artifactsDir !== "string" || config.artifactsDir.trim().length === 0) {
    throw new GatewayError("BAD_REQUEST", "artifactsDir must be a non-empty directory path");
  }
  if (config.artifactsDir.includes("\0")) {
    throw new GatewayError("BAD_REQUEST", "artifactsDir must not contain null bytes");
  }

  const configuredRoot = resolve(config.artifactsDir);
  mkdirSync(configuredRoot, { recursive: true, mode: 0o700 });
  const rootReal = realpathSync(configuredRoot);

  function resolveSafePath(tenantId: TenantId, artifactId: string): string {
    const safeTenant = assertSafePathSegment(tenantId, "tenantId");
    const safeArtifact = assertSafePathSegment(artifactId, "artifactId");

    const tenantDir = resolve(rootReal, safeTenant);
    if (!isStrictlyInside(rootReal, tenantDir)) {
      throw new GatewayError("BAD_REQUEST", "Tenant directory escapes artifact root");
    }

    const filePath = resolve(tenantDir, safeArtifact);
    if (!isStrictlyInside(tenantDir, filePath)) {
      throw new GatewayError("BAD_REQUEST", "Artifact path escapes tenant root");
    }

    return filePath;
  }

  async function assertRealTenantDir(tenantId: TenantId, createIfMissing: boolean): Promise<string> {
    const safeTenant = assertSafePathSegment(tenantId, "tenantId");
    const tenantDir = resolve(rootReal, safeTenant);
    if (!isStrictlyInside(rootReal, tenantDir)) {
      throw new GatewayError("BAD_REQUEST", "Tenant directory escapes artifact root");
    }

    try {
      const st = await lstat(tenantDir);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new GatewayError("BAD_REQUEST", "Symlink or non-directory detected at tenant artifact root");
      }
      const realTenant = await realpath(tenantDir);
      if (realTenant !== tenantDir || !isStrictlyInside(rootReal, realTenant)) {
        throw new GatewayError("BAD_REQUEST", "Tenant directory symlink escape rejected");
      }
      return realTenant;
    } catch (err) {
      if (err instanceof GatewayError) {
        throw err;
      }
      if (isErrnoException(err) && err.code === "ENOENT") {
        if (!createIfMissing) {
          return tenantDir;
        }
        await mkdir(tenantDir, { recursive: false, mode: 0o700 });
        const st = await lstat(tenantDir);
        if (st.isSymbolicLink() || !st.isDirectory()) {
          throw new GatewayError("BAD_REQUEST", "Tenant artifact root failed symlink verification");
        }
        const realTenant = await realpath(tenantDir);
        if (realTenant !== tenantDir || !isStrictlyInside(rootReal, realTenant)) {
          throw new GatewayError("BAD_REQUEST", "Tenant directory symlink escape rejected");
        }
        return realTenant;
      }
      throw err;
    }
  }

  async function assertTargetNotSymlink(tenantReal: string, filePath: string): Promise<boolean> {
    if (!isStrictlyInside(tenantReal, filePath)) {
      throw new GatewayError("BAD_REQUEST", "Artifact path escapes tenant root");
    }
    try {
      const st = await lstat(filePath);
      if (st.isSymbolicLink() || !st.isFile()) {
        throw new GatewayError("BAD_REQUEST", "Symlink or non-regular file rejected in artifact store");
      }
      const realFile = await realpath(filePath);
      if (realFile !== filePath || !isStrictlyInside(tenantReal, realFile)) {
        throw new GatewayError("BAD_REQUEST", "Artifact file symlink escape rejected");
      }
      return true;
    } catch (err) {
      if (err instanceof GatewayError) {
        throw err;
      }
      if (isErrnoException(err) && err.code === "ENOENT") {
        return false;
      }
      throw err;
    }
  }

  const noFollowFlag = fsConstants.O_NOFOLLOW ?? 0;

  return {
    rootDir: rootReal,

    resolveSafePath,

    async write(
      tenantId: TenantId,
      artifactId: string,
      bytes: Uint8Array
    ): Promise<{ storageKey: string; path: string }> {
      const targetPath = resolveSafePath(tenantId, artifactId);
      const tenantReal = await assertRealTenantDir(tenantId, true);
      await assertTargetNotSymlink(tenantReal, targetPath);

      const tmpName = `.tmp-${artifactId}-${randomBytes(8).toString("hex")}`;
      const tmpPath = resolve(tenantReal, tmpName);
      if (!isStrictlyInside(tenantReal, tmpPath)) {
        throw new GatewayError("BAD_REQUEST", "Temporary artifact path escapes tenant root");
      }

      const flags = fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | noFollowFlag;
      let handle: Awaited<ReturnType<typeof open>> | null = null;
      try {
        handle = await open(tmpPath, flags, 0o600);
        await handle.writeFile(bytes);
        await handle.sync();
        await handle.close();
        handle = null;

        // Re-check target immediately prior to atomic rename
        await assertTargetNotSymlink(tenantReal, targetPath);
        await rename(tmpPath, targetPath);
      } catch (err) {
        if (handle !== null) {
          await handle.close().catch(() => {});
        }
        await unlink(tmpPath).catch(() => {});
        if (err instanceof GatewayError) {
          throw err;
        }
        if (isErrnoException(err) && err.code === "ELOOP") {
          throw new GatewayError("BAD_REQUEST", "Symlink blocked during artifact write");
        }
        throw err;
      }

      return {
        storageKey: `${tenantId}/${artifactId}`,
        path: targetPath,
      };
    },

    async read(tenantId: TenantId, artifactId: string): Promise<Uint8Array | null> {
      const targetPath = resolveSafePath(tenantId, artifactId);
      const tenantReal = await assertRealTenantDir(tenantId, false);
      const existsOnDisk = await assertTargetNotSymlink(tenantReal, targetPath);
      if (!existsOnDisk) {
        return null;
      }

      let handle: Awaited<ReturnType<typeof open>> | null = null;
      try {
        handle = await open(targetPath, fsConstants.O_RDONLY | noFollowFlag);
        const st = await handle.stat();
        if (!st.isFile()) {
          throw new GatewayError("BAD_REQUEST", "Non-regular artifact file rejected");
        }
        const buf = await handle.readFile();
        return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
      } catch (err) {
        if (err instanceof GatewayError) {
          throw err;
        }
        if (isErrnoException(err) && err.code === "ENOENT") {
          return null;
        }
        if (isErrnoException(err) && err.code === "ELOOP") {
          throw new GatewayError("BAD_REQUEST", "Symlink blocked during artifact read");
        }
        throw err;
      } finally {
        if (handle !== null) {
          await handle.close().catch(() => {});
        }
      }
    },

    async delete(tenantId: TenantId, artifactId: string): Promise<{ deleted: boolean }> {
      const targetPath = resolveSafePath(tenantId, artifactId);
      const tenantReal = await assertRealTenantDir(tenantId, false);
      const existsOnDisk = await assertTargetNotSymlink(tenantReal, targetPath);
      if (!existsOnDisk) {
        return { deleted: false };
      }

      try {
        await unlink(targetPath);
        return { deleted: true };
      } catch (err) {
        if (isErrnoException(err) && err.code === "ENOENT") {
          return { deleted: false };
        }
        throw err;
      }
    },

    async exists(tenantId: TenantId, artifactId: string): Promise<boolean> {
      const targetPath = resolveSafePath(tenantId, artifactId);
      const tenantReal = await assertRealTenantDir(tenantId, false);
      return assertTargetNotSymlink(tenantReal, targetPath);
    },
  };
}
