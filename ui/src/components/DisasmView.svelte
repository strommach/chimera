<script lang="ts">
  import {
    FlowTag,
    RowKind,
    formatHex,
    readDisasmSlice,
    type DisasmRow,
  } from '../lib/ipc';

  const ROW_HEIGHT = 22;
  const OVERSCAN = 15;

  interface Props {
    totalLines: number;
    selectedAddr: number;
    targetLine: number | null;
    refreshTick: number;
    onSelectAddr: (addr: number) => void;
    onNavigateAddr: (addr: number) => void;
  }

  let {
    totalLines,
    selectedAddr,
    targetLine,
    refreshTick,
    onSelectAddr,
    onNavigateAddr,
  }: Props = $props();

  let containerEl: HTMLDivElement | undefined = $state();
  let scrollTop = $state(0);
  let viewportHeight = $state(600);
  let rows = $state<DisasmRow[]>([]);
  let sliceStart = $state(0);
  let fetchSeq = 0;

  let totalHeight = $derived(Math.max(totalLines * ROW_HEIGHT, viewportHeight));

  async function loadViewport(start: number, count: number) {
    if (totalLines <= 0) {
      rows = [];
      sliceStart = 0;
      return;
    }
    const clampedStart = Math.max(0, Math.min(start, Math.max(0, totalLines - 1)));
    const seq = ++fetchSeq;
    try {
      const frame = await readDisasmSlice(clampedStart, count);
      if (seq === fetchSeq) {
        sliceStart = frame.startLine;
        rows = frame.rows;
      }
    } catch (err) {
      console.error('Failed to read disasm viewport slice:', err);
    }
  }

  $effect(() => {
    // Re-fetch when scroll position, viewport size, totalLines, or refreshTick changes.
    const _tick = refreshTick;
    const _total = totalLines;
    const start = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
    const count = Math.ceil(viewportHeight / ROW_HEIGHT) + OVERSCAN * 2;
    void _tick;
    void _total;
    void loadViewport(start, count);
  });

  $effect(() => {
    if (targetLine !== null && containerEl) {
      const desiredTop = Math.max(0, targetLine * ROW_HEIGHT - Math.floor(viewportHeight * 0.2));
      containerEl.scrollTop = desiredTop;
      scrollTop = desiredTop;
    }
  });

  function handleScroll() {
    if (containerEl) {
      scrollTop = containerEl.scrollTop;
    }
  }

  function mnemonicClass(flow: FlowTag): string {
    switch (flow) {
      case FlowTag.Call:
      case FlowTag.IndirectCall:
        return 'mnem-call';
      case FlowTag.UnconditionalBranch:
      case FlowTag.ConditionalBranch:
      case FlowTag.IndirectBranch:
        return 'mnem-branch';
      case FlowTag.Return:
        return 'mnem-ret';
      case FlowTag.Trap:
        return 'mnem-trap';
      default:
        return 'mnem-normal';
    }
  }
</script>

<div
  class="disasm-viewport"
  bind:this={containerEl}
  bind:clientHeight={viewportHeight}
  onscroll={handleScroll}
>
  <div class="spacer" style:height="{totalHeight}px">
    <div
      class="rows-layer"
      style:transform="translateY({sliceStart * ROW_HEIGHT}px)"
    >
      {#each rows as row (row.lineIndex)}
        {#if row.kind === RowKind.Blank}
          <div class="row row-blank"></div>
        {:else if row.kind === RowKind.FuncHeader}
          <div
            class="row row-func"
            class:selected={row.addr === selectedAddr}
            style:border-left-color={row.color || 'var(--blue)'}
            role="button"
            tabindex="0"
            onclick={() => onSelectAddr(row.addr)}
            onkeydown={(e) => e.key === 'Enter' && onSelectAddr(row.addr)}
          >
            <span class="addr">{formatHex(row.addr)}</span>
            <span class="func-name" style:color={row.color || 'var(--blue)'}>{row.primary}</span>
            <span class="func-meta">{row.secondary}</span>
            {#if row.comment}
              <span class="comment">; {row.comment}</span>
            {/if}
          </div>
        {:else if row.kind === RowKind.BlockLabel}
          <div
            class="row row-label"
            class:selected={row.addr === selectedAddr}
            role="button"
            tabindex="0"
            onclick={() => onSelectAddr(row.addr)}
            onkeydown={(e) => e.key === 'Enter' && onSelectAddr(row.addr)}
          >
            <span class="addr">{formatHex(row.addr)}</span>
            <span class="label-name">{row.primary}</span>
            {#if row.secondary}
              <span class="label-preds">; {row.secondary}</span>
            {/if}
          </div>
        {:else}
          <div
            class="row row-insn"
            class:selected={row.addr === selectedAddr}
            style:border-left-color={row.color || 'transparent'}
            role="button"
            tabindex="0"
            onclick={() => onSelectAddr(row.addr)}
            ondblclick={() => {
              if (row.targetAddr > 0) onNavigateAddr(row.targetAddr);
            }}
            onkeydown={(e) => {
              if (e.key === 'Enter' && row.targetAddr > 0) {
                onNavigateAddr(row.targetAddr);
              }
            }}
          >
            <span class="addr">{formatHex(row.addr)}</span>
            <span class="bytes">{row.bytesHex}</span>
            <span class="mnem {mnemonicClass(row.flow)}">{row.primary}</span>
            <span
              class="ops"
              class:clickable={row.targetAddr > 0}
              title={row.targetAddr > 0 ? `Double-click to jump to ${formatHex(row.targetAddr)}` : ''}
            >
              {row.secondary}
            </span>
            {#if row.comment}
              <span class="comment">; {row.comment}</span>
            {/if}
          </div>
        {/if}
      {/each}
    </div>
  </div>
</div>

<style>
  .disasm-viewport {
    position: relative;
    width: 100%;
    height: 100%;
    overflow-y: auto;
    overflow-x: auto;
    font-family: var(--font-mono);
    font-size: 12px;
    background: var(--bg-0);
    user-select: text;
  }

  .spacer {
    position: relative;
    width: 100%;
    min-width: 760px;
  }

  .rows-layer {
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    will-change: transform;
  }

  .row {
    height: 22px;
    line-height: 22px;
    display: flex;
    align-items: center;
    padding: 0 10px;
    gap: 12px;
    white-space: nowrap;
    border-left: 3px solid transparent;
    cursor: default;
  }

  .row:not(.row-blank):hover {
    background: var(--bg-hover);
  }

  .row.selected {
    background: var(--bg-selected) !important;
  }

  .row-func {
    background: #1b202b;
    border-top: 1px solid #282e3b;
    font-weight: 600;
  }

  .row-label {
    color: var(--purple);
  }

  .addr {
    color: var(--text-2);
    width: 132px;
    flex-shrink: 0;
  }

  .bytes {
    color: #545d70;
    width: 168px;
    flex-shrink: 0;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .mnem {
    width: 78px;
    flex-shrink: 0;
    font-weight: 600;
  }

  .mnem-normal {
    color: var(--text-0);
  }

  .mnem-call {
    color: var(--blue);
  }

  .mnem-branch {
    color: var(--orange);
  }

  .mnem-ret {
    color: var(--purple);
  }

  .mnem-trap {
    color: var(--red);
  }

  .ops {
    color: #c8d0df;
    min-width: 220px;
    flex-shrink: 0;
  }

  .ops.clickable {
    color: var(--cyan);
    cursor: pointer;
  }

  .ops.clickable:hover {
    text-decoration: underline;
  }

  .func-name {
    color: var(--blue);
  }

  .func-meta {
    color: var(--text-2);
    font-weight: 400;
    font-size: 11px;
  }

  .label-name {
    color: var(--purple);
  }

  .label-preds {
    color: var(--text-2);
    font-size: 11px;
  }

  .comment {
    color: var(--green);
    overflow: hidden;
    text-overflow: ellipsis;
  }
</style>
