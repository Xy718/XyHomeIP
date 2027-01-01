import test from 'node:test'
import assert from 'node:assert/strict'
import { lintHtmlParenData, lintScriptParenData } from './paren-data-policy.mjs'

test('HTML可见文本与UI属性中的半角/全角括号承载数据必须被拦截，pre代码块与CSS内联var()放行', () => {
  const html = `<!doctype html>
<html>
<head><title>Demo</title></head>
<body>
  <button type="button" style="color: var(--text-main)">连接 (51)</button>
  <span class="status-pill">已接管后台服务（PID 14819）</span>
  <label for="port">UDP监听端口(0为随机)</label>
  <input id="port" placeholder="默认19820(留空随机)" />
  <pre id="svc-code">ExecStart=/usr/bin/xyhomeipd (raw preview)</pre>
</body>
</html>`
  const issues = lintHtmlParenData(html, 'index.html')
  assert.equal(issues.length, 4, `期望检出4处违规，实际: ${JSON.stringify(issues)}`)
  assert.deepEqual(
    issues.map(i => i.line),
    [5, 6, 7, 8]
  )
})

test('JS跨${}插值模板字符串、option括号副标与DOM文本写入必须被拦截，SVG translate、Tailwind任意CSS函数与选择器放行', () => {
  const js = `
//注释中的括号(不应触发)
const re = /foo(bar)/g;
const el = document.querySelector(":not(.hidden)");
const mq = window.matchMedia("(prefers-color-scheme: dark)");
el.style.transform = "translate(12px, 24px)";
const cls = "shadow-[0_10px_28px_rgba(0,0,0,0.14)] grid-cols-[minmax(0,1fr)_auto]";
const colWidth = "calc((100% - 228px) * 0.21)";
const vtPseudo = "::view-transition-new(root)";
const svg = \`<g transform="translate(\${mx}, \${my})"><text style="fill:var(--ok-text)">QUIC v4</text></g>\`;

badge.textContent = \`已接管后台服务(PID \${daemonPid})\`;
const opt = \`<option value="\${id}">\${name} (\${id})</option>\`;
const countLabel = \`已选节点（\${selected.length}）\`;
const natMap = { cone: "锥型NAT(易直连)" };
`
  const issues = lintScriptParenData(js, 'app.js')
  assert.equal(issues.length, 4, `期望检出4处违规，实际: ${JSON.stringify(issues)}`)
  assert.deepEqual(
    issues.map(i => i.line),
    [12, 13, 14, 15]
  )
})

test('TSX组件中的TypeScript泛型与函数调用表达式放行，JSX子文本与data-tip中的括号数据必须被拦截', () => {
  const tsx = `
import React, { useRef } from 'react';

export const Toolbar = React.forwardRef<HTMLDivElement, { items: string[]; formatCount: (n: number) => string }>(
  ({ items, formatCount }, ref) => {
    const anchorRef = useRef<HTMLElement | null>(null);
    return (
      <div ref={ref}>
        <button type="button">{formatCount(items.length)}</button>
        <button type="button" data-tip={\`共 \${items.length} 项 (点击展开)\`}>连接 ({items.length})</button>
        <span>在线节点（{items.length}）</span>
      </div>
    );
  }
);
`
  const issues = lintScriptParenData(tsx, 'Toolbar.tsx')
  assert.equal(issues.length, 3, `期望检出3处TSX违规，实际: ${JSON.stringify(issues)}`)
})
