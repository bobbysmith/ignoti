import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Plugin } from 'vite';

const PACKAGE_ROOT = /^(.*[\\/]node_modules[\\/](?:@[^\\/]+[\\/])?[^\\/]+)[\\/]/;
const LICENSE_FILE = /^licen[cs]e(\.(md|txt))?$/i;

interface BundledPackage {
  name: string;
  version: string;
  license: string;
  text: string;
}

function readPackage(root: string): BundledPackage {
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  const file = readdirSync(root).find(f => LICENSE_FILE.test(f));
  if (!file) {
    throw new Error(`${pkg.name}@${pkg.version} is bundled but ships no license file`);
  }
  return {
    name: pkg.name,
    version: pkg.version,
    license: pkg.license,
    text: readFileSync(join(root, file), 'utf8').trim(),
  };
}

// Writes dist/THIRD_PARTY_LICENSES with the license of every package bundled into the output.
export function thirdPartyLicenses(): Plugin {
  return {
    name: 'third-party-licenses',
    apply: 'build',
    generateBundle(_options, bundle) {
      const roots = new Set<string>();
      for (const output of Object.values(bundle)) {
        if (output.type !== 'chunk') continue;
        for (const id of output.moduleIds) {
          const match = PACKAGE_ROOT.exec(id);
          if (match && existsSync(join(match[1], 'package.json'))) roots.add(match[1]);
        }
      }

      const packages = [...roots].map(readPackage).sort((a, b) => a.name.localeCompare(b.name));

      const sections = packages.map(p => `${p.name}@${p.version} (${p.license})\n\n${p.text}`);
      this.emitFile({
        type: 'asset',
        fileName: 'THIRD_PARTY_LICENSES',
        source: `This package bundles the following third-party software.\n\n${sections.join(`\n\n${'-'.repeat(80)}\n\n`)}\n`,
      });
    },
  };
}
