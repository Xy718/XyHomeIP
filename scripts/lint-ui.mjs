#!/usr/bin/env node
//前端UI静态门禁(no-paren-data)：扫描 web/index.html 与 web/src 下全部前端源码，拦截使用 () / （） 承载数据的反模式
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { lintHtmlParenData, lintScriptParenData } from './paren-data-policy.mjs'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(__dirname, '..')

const UI_TEXT_ATTRS = new Set([
  'placeholder',
  'aria-label',
  'data-tooltip',
  'data-tip',
  'data-tip-desc',
  'alt',
  'label',
])

function collectFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      if (entry.name === 'node_modules' || entry.name === 'dist') continue
      collectFiles(fullPath, out)
      continue
    }
    if (!/\.(?:html|ts|tsx|js|jsx|mjs)$/i.test(entry.name)) continue
    if (/\.test\.(?:ts|tsx|js|mjs)$/i.test(entry.name) || /\.d\.ts$/i.test(entry.name)) continue
    out.push(fullPath)
  }
  return out
}

const targets = [
  path.join(repoRoot, 'web', 'index.html'),
  ...collectFiles(path.join(repoRoot, 'web', 'src')).sort(),
]

const allIssues = []
for (const absPath of targets) {
  if (!fs.existsSync(absPath)) continue
  const relPath = path.relative(repoRoot, absPath).replace(/\\/g, '/')
  const source = fs.readFileSync(absPath, 'utf8')
  const issues = relPath.endsWith('.html')
    ? lintHtmlParenData(source, relPath, { uiTextAttributes: UI_TEXT_ATTRS })
    : lintScriptParenData(source, relPath, { uiTextAttributes: UI_TEXT_ATTRS })
  allIssues.push(...issues)
}

if (allIssues.length > 0) {
  console.error(`UI lint failed (${allIssues.length} no-paren-data violation${allIssues.length > 1 ? 's' : ''}):`)
  for (const issue of allIssues) {
    console.error(`  ${issue.file}:${issue.line}:${issue.col} [${issue.rule}] ${issue.message}`)
  }
  process.exit(1)
}

console.log(`UI lint passed (${targets.length} files checked, 0 no-paren-data violations).`)
