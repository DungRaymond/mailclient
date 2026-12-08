const path = require('node:path');
const esbuild = require('esbuild');

esbuild.buildSync({
  entryPoints: [require.resolve('sanitize-html')],
  bundle: true,
  platform: 'node',
  target: 'node22',
  format: 'cjs',
  outfile: path.join(__dirname, '..', 'generated', 'sanitize-html.cjs'),
  logLevel: 'info',
});
