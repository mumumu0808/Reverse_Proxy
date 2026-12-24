import { gzipSync } from 'node:zlib'
import { readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'

// Compress once on the build host, rather than spending router CPU per request.
// Assets are embedded in the program as gzip only; the server unpacks them for the
// rare client that does not accept gzip. index.html also keeps its original.
export function precompressedAssets() {
  let outDir
  return {
    name: 'precompressed-assets',
    apply: 'build',
    configResolved(config) {
      outDir = resolve(config.root, config.build.outDir)
    },
    closeBundle() {
      function visit(dir) {
        for (const entry of readdirSync(dir, { withFileTypes: true })) {
          const path = join(dir, entry.name)
          if (entry.isDirectory()) visit(path)
          else if (/\.(?:html|css|js|svg|json)$/.test(entry.name)) {
            const content = readFileSync(path)
            const compressed = gzipSync(content, { level: 9 })
            if (compressed.length >= content.length) continue
            writeFileSync(`${path}.gz`, compressed)
            if (path !== join(outDir, 'index.html')) rmSync(path)
          }
        }
      }
      visit(outDir)
    }
  }
}
