<script lang="ts">
  import { decompileFunction, formatHex, type DecompiledFunction } from '../lib/ipc';

  interface Props {
    selectedAddr: number;
    refreshTick: number;
    onSelectAddr: (addr: number) => void;
  }

  let { selectedAddr, refreshTick, onSelectAddr }: Props = $props();

  let result = $state<DecompiledFunction | null>(null);
  let mode = $state<'c' | 'pcode'>('c');
  let copied = $state(false);
  let loadSeq = 0;

  $effect(() => {
    const addr = selectedAddr;
    const _tick = refreshTick;
    void _tick;
    const seq = ++loadSeq;
    void decompileFunction(addr)
      .then((res) => {
        if (seq === loadSeq) {
          result = res;
        }
      })
      .catch((err) => console.error('Decompile failed:', err));
  });

  async function copyCode() {
    if (!result) return;
    const text = mode === 'c' ? result.code : result.pcode;
    try {
      await navigator.clipboard.writeText(text);
      copied = true;
      setTimeout(() => (copied = false), 1400);
    } catch {
      // Clipboard may be unavailable outside secure context.
    }
  }

  interface Token {
    kind: 'plain' | 'kw' | 'type' | 'str' | 'num' | 'comment' | 'call';
    text: string;
  }

  const KEYWORDS = new Set(['if', 'else', 'while', 'do', 'return', 'goto', 'for', 'switch', 'case']);
  const TYPES = new Set([
    'void',
    'int8_t',
    'int16_t',
    'int32_t',
    'int64_t',
    'uint8_t',
    'uint16_t',
    'uint32_t',
    'uint64_t',
  ]);

  function tokenizeC(line: string): Token[] {
    const tokens: Token[] = [];
    let i = 0;
    while (i < line.length) {
      if (line.startsWith('//', i)) {
        tokens.push({ kind: 'comment', text: line.slice(i) });
        break;
      }
      if (line.startsWith('/*', i)) {
        const end = line.indexOf('*/', i + 2);
        const stop = end === -1 ? line.length : end + 2;
        tokens.push({ kind: 'comment', text: line.slice(i, stop) });
        i = stop;
        continue;
      }
      if (line[i] === '"') {
        let j = i + 1;
        while (j < line.length && line[j] !== '"') {
          if (line[j] === '\\') j += 2;
          else j += 1;
        }
        const stop = Math.min(line.length, j + 1);
        tokens.push({ kind: 'str', text: line.slice(i, stop) });
        i = stop;
        continue;
      }
      if (/[A-Za-z_]/.test(line[i])) {
        let j = i + 1;
        while (j < line.length && /[A-Za-z0-9_]/.test(line[j])) j += 1;
        const word = line.slice(i, j);
        if (KEYWORDS.has(word)) {
          tokens.push({ kind: 'kw', text: word });
        } else if (TYPES.has(word)) {
          tokens.push({ kind: 'type', text: word });
        } else if (line[j] === '(') {
          tokens.push({ kind: 'call', text: word });
        } else {
          tokens.push({ kind: 'plain', text: word });
        }
        i = j;
        continue;
      }
      if (/[0-9]/.test(line[i])) {
        let j = i + 1;
        while (j < line.length && /[0-9a-fA-FxX]/.test(line[j])) j += 1;
        tokens.push({ kind: 'num', text: line.slice(i, j) });
        i = j;
        continue;
      }
      let j = i + 1;
      while (
        j < line.length &&
        !/[A-Za-z0-9_"/]/.test(line[j]) &&
        !line.startsWith('/*', j)
      ) {
        j += 1;
      }
      tokens.push({ kind: 'plain', text: line.slice(i, j) });
      i = j;
    }
    return tokens;
  }
</script>

<div class="decomp-shell">
  <div class="decomp-toolbar">
    {#if result}
      <span class="title">
        {result.func_name}
        <span class="addr-pill">{formatHex(result.func_entry)}</span>
      </span>
    {:else}
      <span class="title">Select a function to decompile</span>
    {/if}

    <div class="controls">
      <button class:active={mode === 'c'} onclick={() => (mode = 'c')}>C Pseudocode</button>
      <button class:active={mode === 'pcode'} onclick={() => (mode = 'pcode')}>P-Code IR</button>
      <button onclick={copyCode} disabled={!result}>
        {copied ? 'Copied!' : 'Copy'}
      </button>
    </div>
  </div>

  <div class="decomp-body">
    {#if !result}
      <div class="empty">No function selected for decompilation.</div>
    {:else if mode === 'c'}
      <div class="code-lines">
        {#each result.lines as line (line.line_no)}
          <div
            class="code-row"
            class:selected={line.addr !== undefined && line.addr === selectedAddr}
            class:clickable={line.addr !== undefined}
            role="button"
            tabindex="0"
            onclick={() => {
              if (line.addr !== undefined) onSelectAddr(line.addr);
            }}
            onkeydown={(e) => {
              if (e.key === 'Enter' && line.addr !== undefined) onSelectAddr(line.addr);
            }}
          >
            <span class="gutter-no">{line.line_no}</span>
            <span class="gutter-addr">
              {line.addr !== undefined ? formatHex(line.addr, 6) : ''}
            </span>
            <span class="code-text" style:padding-left="{line.indent * 18}px">
              {#each tokenizeC(line.text) as tok}
                <span class="tok-{tok.kind}">{tok.text}</span>
              {/each}
            </span>
          </div>
        {/each}
      </div>
    {:else}
      <pre class="pcode-view">{result.pcode}</pre>
    {/if}
  </div>
</div>

<style>
  .decomp-shell {
    display: flex;
    flex-direction: column;
    width: 100%;
    height: 100%;
    background: var(--bg-0);
  }

  .decomp-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 6px 12px;
    background: var(--bg-1);
    border-bottom: 1px solid var(--border);
  }

  .title {
    font-family: var(--font-mono);
    font-size: 12px;
    font-weight: 600;
    color: var(--blue);
  }

  .addr-pill {
    margin-left: 8px;
    color: var(--text-2);
    font-weight: 400;
  }

  .controls {
    display: flex;
    gap: 5px;
  }

  .controls button.active {
    background: #2b4b73;
    border-color: var(--blue);
  }

  .decomp-body {
    flex: 1;
    overflow: auto;
    font-family: var(--font-mono);
    font-size: 12.5px;
  }

  .code-lines {
    padding: 10px 0;
    min-width: 600px;
  }

  .code-row {
    display: flex;
    align-items: baseline;
    line-height: 22px;
    min-height: 22px;
    padding: 0 12px;
    white-space: pre;
  }

  .code-row.clickable {
    cursor: pointer;
  }

  .code-row:hover {
    background: var(--bg-hover);
  }

  .code-row.selected {
    background: var(--bg-selected) !important;
  }

  .gutter-no {
    width: 36px;
    text-align: right;
    padding-right: 12px;
    color: #4f586b;
    flex-shrink: 0;
    user-select: none;
  }

  .gutter-addr {
    width: 96px;
    color: #5a6478;
    font-size: 11px;
    flex-shrink: 0;
    user-select: none;
  }

  .code-text {
    color: var(--text-0);
  }

  .tok-kw {
    color: var(--purple);
    font-weight: 600;
  }

  .tok-type {
    color: var(--yellow);
  }

  .tok-call {
    color: var(--blue);
  }

  .tok-str {
    color: var(--green);
  }

  .tok-num {
    color: var(--orange);
  }

  .tok-comment {
    color: #6b768c;
    font-style: italic;
  }

  .pcode-view {
    padding: 12px 16px;
    color: var(--text-0);
    line-height: 1.55;
    font-size: 12px;
    white-space: pre;
  }

  .empty {
    padding: 24px;
    color: var(--text-2);
  }
</style>
