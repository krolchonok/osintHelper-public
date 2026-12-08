// Bundles a web/src JSX module to CommonJS with rolldown (shipped with Vite) so node:test can
// render real Preact components to HTML without a browser or a dev server.
const fs = require('node:fs');
const path = require('node:path');
const { rolldown } = require('rolldown');

const root = path.join(__dirname, '../..');
// Inside node_modules so the bundle resolves the project's single preact instance.
const cacheDir = path.join(root, 'node_modules/.cache/osint-web-test');

async function loadWebModule(relPath) {
  const bundle = await rolldown({
    input: path.join(root, 'web/src', relPath),
    platform: 'node',
    external: (id) => id === 'preact' || id.startsWith('preact/'),
    transform: { jsx: { runtime: 'automatic', importSource: 'preact' } },
    logLevel: 'silent',
  });
  const file = path.join(cacheDir, `${relPath.replace(/[^\w.-]+/g, '_')}.${process.pid}.cjs`);
  try {
    await bundle.write({ file, format: 'cjs' });
    return require(file);
  } finally {
    await bundle.close();
    fs.rmSync(file, { force: true });
  }
}

const { renderToString } = require('preact-render-to-string');
const { h } = require('preact');

module.exports = { loadWebModule, renderToString, h };
