#!/usr/bin/env node
/**
 * Approval Lens — Reproducible Restricted-Beta Release Packager (`npm run package:beta`)
 *
 * 1. Runs a clean `--beta` build (`dist-beta/`).
 * 2. Audits manifest permissions, CSP, version, file inventory, and bundle contents
 *    to ensure zero development/agent/secret leakage.
 * 3. Produces a byte-for-byte deterministic ZIP archive (`release/approval-lens-v<version>.zip`),
 *    `release/SHA256SUMS.txt`, and `release/package-manifest.json`.
 */

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, posix, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateRawSync } from 'node:zlib';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');
const isMainnet = process.argv.includes('--mainnet');
const distTargetDir = resolve(rootDir, isMainnet ? 'dist-mainnet' : 'dist-beta');
const releaseDir = resolve(rootDir, isMainnet ? 'release-mainnet' : 'release');

const ALLOWED_EXTENSIONS = new Set(['.json', '.js', '.html', '.css', '.png', '.svg']);
const FORBIDDEN_BUNDLE_PATTERNS = [
  'Approval Lens — Development',
  'GEMINI_API_KEY',
  'SEPOLIA_WALLET_A_PRIVATE_KEY',
  'SEPOLIA_WALLET_B_PRIVATE_KEY',
  'run-sepolia-agents',
  'validate-real-metamask',
  'sourceMappingURL=',
];

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function collectFilesSorted(dir, currentDir = dir) {
  const entries = readdirSync(currentDir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const fullPath = join(currentDir, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectFilesSorted(dir, fullPath));
    } else if (entry.isFile()) {
      const relPosix = relative(dir, fullPath).split(sep).join(posix.sep);
      files.push({ fullPath, relPosix });
    }
  }
  return files.sort((a, b) => (a.relPosix < b.relPosix ? -1 : a.relPosix > b.relPosix ? 1 : 0));
}

function buildDeterministicZip(fileEntries) {
  // Fixed MS-DOS epoch timestamp: 1980-01-01 00:00:00
  const DOS_TIME = 0x0000;
  const DOS_DATE = 0x0021;
  const UTF8_FLAG = 0x0800;
  const DEFLATE_METHOD = 8;
  const VERSION = 20;

  const localParts = [];
  const centralParts = [];
  let localOffset = 0;

  for (const item of fileEntries) {
    const nameBytes = Buffer.from(item.relPosix, 'utf8');
    const rawBuf = item.content;
    const compBuf = deflateRawSync(rawBuf, { level: 9 });
    const crc = crc32(rawBuf);

    const localHeader = Buffer.alloc(30 + nameBytes.length);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(VERSION, 4);
    localHeader.writeUInt16LE(UTF8_FLAG, 6);
    localHeader.writeUInt16LE(DEFLATE_METHOD, 8);
    localHeader.writeUInt16LE(DOS_TIME, 10);
    localHeader.writeUInt16LE(DOS_DATE, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compBuf.length, 18);
    localHeader.writeUInt32LE(rawBuf.length, 22);
    localHeader.writeUInt16LE(nameBytes.length, 26);
    localHeader.writeUInt16LE(0, 28);
    nameBytes.copy(localHeader, 30);

    const centralHeader = Buffer.alloc(46 + nameBytes.length);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(VERSION, 4);
    centralHeader.writeUInt16LE(VERSION, 6);
    centralHeader.writeUInt16LE(UTF8_FLAG, 8);
    centralHeader.writeUInt16LE(DEFLATE_METHOD, 10);
    centralHeader.writeUInt16LE(DOS_TIME, 12);
    centralHeader.writeUInt16LE(DOS_DATE, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(compBuf.length, 20);
    centralHeader.writeUInt32LE(rawBuf.length, 24);
    centralHeader.writeUInt16LE(nameBytes.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(localOffset, 42);
    nameBytes.copy(centralHeader, 46);

    localParts.push(localHeader, compBuf);
    centralParts.push(centralHeader);
    localOffset += localHeader.length + compBuf.length;
  }

  const centralDirBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(fileEntries.length, 8);
  eocd.writeUInt16LE(fileEntries.length, 10);
  eocd.writeUInt32LE(centralDirBuf.length, 12);
  eocd.writeUInt32LE(localOffset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDirBuf, eocd]);
}

function assertCondition(cond, msg) {
  if (!cond) {
    throw new Error(`[package:beta audit failed] ${msg}`);
  }
}

function main() {
  const pkg = JSON.parse(readFileSync(resolve(rootDir, 'package.json'), 'utf8'));
  const targetBuildFlag = isMainnet ? '--mainnet' : '--beta';
  const expectedVersionName = isMainnet ? pkg.version : '0.5.0-rc.1';
  const expectedManifestName = isMainnet
    ? 'Approval Lens — Mainnet RC'
    : 'Approval Lens — Sepolia Closed Beta';
  const versionTag = isMainnet ? `v${pkg.version}-mainnet` : `v${expectedVersionName}`;

  // 1. Run clean target build
  execFileSync(process.execPath, [resolve(rootDir, 'scripts/build.mjs'), targetBuildFlag], {
    cwd: rootDir,
    stdio: 'inherit',
  });
  assertCondition(existsSync(distTargetDir), `${distTargetDir} directory was not created`);

  // 2. Audit manifest.json permissions, CSP, and identity
  const manifestPath = resolve(distTargetDir, 'manifest.json');
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));

  assertCondition(manifest.manifest_version === 3, 'manifest_version must be 3');
  assertCondition(
    manifest.name === expectedManifestName,
    `Unexpected manifest.name: ${manifest.name} (expected ${expectedManifestName})`,
  );
  assertCondition(
    manifest.version_name === expectedVersionName,
    `manifest.version_name (${manifest.version_name}) must match ${expectedVersionName}`,
  );
  assertCondition(
    Array.isArray(manifest.permissions) &&
      manifest.permissions.length === 1 &&
      manifest.permissions[0] === 'storage',
    `manifest.permissions must be strictly ["storage"], found ${JSON.stringify(manifest.permissions)}`,
  );
  assertCondition(
    manifest.host_permissions === undefined && manifest.optional_host_permissions === undefined,
    'manifest must not declare host_permissions or optional_host_permissions',
  );
  assertCondition(
    typeof manifest.content_security_policy?.extension_pages === 'string' &&
      manifest.content_security_policy.extension_pages.includes("script-src 'self'") &&
      manifest.content_security_policy.extension_pages.includes("object-src 'none'"),
    'manifest CSP must enforce script-src self and object-src none',
  );

  // 3. Audit every file in dist target directory
  const sortedFiles = collectFilesSorted(distTargetDir);
  const requiredEntries = [
    'manifest.json',
    'background.js',
    'content.js',
    'inpage.js',
    'popup.html',
    'review.html',
    'icons/icon16.png',
    'icons/icon32.png',
    'icons/icon48.png',
    'icons/icon128.png',
    'icons/optical-o-brandmark.svg',
    'icons/optical-crest-wordmark.svg',
  ];
  const presentPaths = new Set(sortedFiles.map((f) => f.relPosix));
  for (const reqPath of requiredEntries) {
    assertCondition(presentPaths.has(reqPath), `Missing required bundle entry: ${reqPath}`);
  }
  assertCondition(
    !presentPaths.has('icons/optical-crest-brandmark.svg'),
    'Retired optical-crest-brandmark.svg must not be shipped in dist-beta',
  );

  let foundPolicyGuard = false;
  const zipInputs = [];
  const inventory = [];

  for (const file of sortedFiles) {
    const ext = posix.extname(file.relPosix).toLowerCase();
    assertCondition(
      ALLOWED_EXTENSIONS.has(ext),
      `Disallowed file extension in ${distTargetDir}: ${file.relPosix}`,
    );
    assertCondition(
      !file.relPosix.includes('.map') &&
        !file.relPosix.includes('.env') &&
        !file.relPosix.includes('.DS_Store'),
      `Forbidden development or OS artifact in ${distTargetDir}: ${file.relPosix}`,
    );

    const content = readFileSync(file.fullPath);
    const sizeBytes = statSync(file.fullPath).size;

    if (ext === '.js' || ext === '.html' || ext === '.css' || ext === '.json') {
      const text = content.toString('utf8');
      for (const pattern of FORBIDDEN_BUNDLE_PATTERNS) {
        assertCondition(
          !text.includes(pattern),
          `Forbidden dev/secret pattern "${pattern}" found in ${file.relPosix}`,
        );
      }
      if (isMainnet) {
        assertCondition(
          !text.includes('Approval Lens — Sepolia Closed Beta'),
          `Sepolia Closed Beta banner leaked into Mainnet build in ${file.relPosix}`,
        );
      }
      const guardMarker = isMainnet
        ? 'UNVERIFIED_NETWORK'
        : 'CLOSED_BETA_SEPOLIA_ONLY_POLICY';
      if (file.relPosix === 'background.js' && text.includes(guardMarker)) {
        foundPolicyGuard = true;
      }
    }

    zipInputs.push({ relPosix: file.relPosix, content });
    inventory.push({
      path: file.relPosix,
      bytes: sizeBytes,
      sha256: sha256Hex(content),
    });
  }

  assertCondition(
    foundPolicyGuard,
    `background.js is missing expected policy enforcement for ${targetBuildFlag}`,
  );

  // 4. Write deterministic ZIP archive, SHA256SUMS.txt, and package-manifest.json
  mkdirSync(releaseDir, { recursive: true });
  const zipFilename = `approval-lens-${versionTag}.zip`;
  const zipPath = resolve(releaseDir, zipFilename);
  const zipBuffer = buildDeterministicZip(zipInputs);
  const zipSha256 = sha256Hex(zipBuffer);

  writeFileSync(zipPath, zipBuffer);
  writeFileSync(resolve(releaseDir, 'SHA256SUMS.txt'), `${zipSha256}  ${zipFilename}\n`);
  writeFileSync(
    resolve(releaseDir, 'package-manifest.json'),
    JSON.stringify(
      {
        name: manifest.name,
        version: manifest.version,
        versionName: manifest.version_name,
        archive: zipFilename,
        archiveBytes: zipBuffer.length,
        archiveSha256: zipSha256,
        permissions: manifest.permissions,
        hostPermissions: manifest.host_permissions ?? [],
        fileCount: inventory.length,
        files: inventory,
      },
      null,
      2,
    ) + '\n',
  );

  // Copy companion release documentation into release directory when present
  const companionDocs = isMainnet
    ? [
        ['docs/MAINNET_INSTALL.md', 'INSTALL.md'],
        ['docs/MAINNET_RELEASE_READINESS.md', 'MAINNET_RELEASE_READINESS.md'],
        ['CHANGELOG.md', 'CHANGELOG.md'],
      ]
    : [
        ['docs/INSTALL.md', 'INSTALL.md'],
        ['docs/TESTER_GUIDE.md', 'TESTER_GUIDE.md'],
        ['CHANGELOG.md', 'CHANGELOG.md'],
        ['docs/BETA_RELEASE_READINESS.md', 'BETA_RELEASE_READINESS.md'],
      ];
  for (const [srcRel, destName] of companionDocs) {
    const srcAbs = resolve(rootDir, srcRel);
    if (existsSync(srcAbs)) {
      cpSync(srcAbs, resolve(releaseDir, destName));
    }
  }

  console.log(`✓ Packaged ${zipFilename} (${zipBuffer.length} bytes)`);
  console.log(`✓ SHA-256: ${zipSha256}`);
  console.log(`✓ Audited ${inventory.length} bundle files (permissions: ["storage"], 0 host_permissions)`);
}

main();
