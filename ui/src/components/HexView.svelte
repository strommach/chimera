<script lang="ts">
  import { formatHex, formatPerms, readHexSlice, type Segment } from '../lib/ipc';

  const ROW_HEIGHT = 22;
  const BYTES_PER_ROW = 16;
  const OVERSCAN = 10;

  interface Props {
    segments: Segment[];
    selectedAddr: number;
    onSelectAddr: (addr: number) => void;
  }

  let { segments, selectedAddr, onSelectAddr }: Props = $props();

  let selectedSegIdx = $state(0);
  let containerEl: HTMLDivElement | undefined = $state();
  let scrollTop = $state(0);
  let viewportHeight = $state(600);
  let sliceVa = $state(0);
  let sliceBytes = $state<Uint8Array>(new Uint8Array(0));
  let fetchSeq = 0;

  let activeSeg = $derived(segments[selectedSegIdx] ?? segments[0] ?? null);
  let totalRows = $derived(
    activeSeg ? Math.max(1, Math.ceil(activeSeg.va_size / BYTES_PER_ROW)) : 0,
  );
  let totalHeight = $derived(Math.max(totalRows * ROW_HEIGHT, viewportHeight));

  // Auto-switch segment and scroll when selectedAddr jumps to a different segment.
  $effect(() => {
    if (!segments.length || selectedAddr <= 0) return;
    const idx = segments.findIndex(
      (s) => selectedAddr >= s.va_start && selectedAddr < s.va_start + s.va_size,
    );
    if (idx !== -1) {
      if (idx !== selectedSegIdx) {
        selectedSegIdx = idx;
      }
      const seg = segments[idx];
      const rowIdx = Math.floor((selectedAddr - seg.va_start) / BYTES_PER_ROW);
      if (containerEl) {
        const targetY = Math.max(0, rowIdx * ROW_HEIGHT - Math.floor(viewportHeight * 0.25));
        const visibleTop = containerEl.scrollTop;
        const visibleBottom = visibleTop + viewportHeight;
        const rowY = rowIdx * ROW_HEIGHT;
        if (rowY < visibleTop || rowY > visibleBottom - ROW_HEIGHT * 2) {
          containerEl.scrollTop = targetY;
          scrollTop = targetY;
        }
      }
    }
  });

  $effect(() => {
    const seg = activeSeg;
    if (!seg) {
      sliceBytes = new Uint8Array(0);
      return;
    }
    const startRow = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
    const rowCount = Math.ceil(viewportHeight / ROW_HEIGHT) + OVERSCAN * 2;
    const va = seg.va_start + startRow * BYTES_PER_ROW;
    const maxLen = Math.min(rowCount * BYTES_PER_ROW, Math.max(0, seg.va_start + seg.va_size - va));
    if (maxLen <= 0) {
      sliceBytes = new Uint8Array(0);
      return;
    }

    const seq = ++fetchSeq;
    void readHexSlice(va, maxLen)
      .then((frame) => {
        if (seq === fetchSeq) {
          sliceVa = frame.va;
          sliceBytes = frame.bytes;
        }
      })
      .catch((err) => console.error('Failed to read hex slice:', err));
  });

  let renderedRows = $derived.by(() => {
    const out: { va: number; bytes: number[]; rowIndex: number }[] = [];
    if (!activeSeg || sliceBytes.length === 0) return out;
    const baseRow = Math.floor((sliceVa - activeSeg.va_start) / BYTES_PER_ROW);
    for (let off = 0; off < sliceBytes.length; off += BYTES_PER_ROW) {
      const len = Math.min(BYTES_PER_ROW, sliceBytes.length - off);
      const rowBytes: number[] = new Array(len);
      for (let i = 0; i < len; i++) {
        rowBytes[i] = sliceBytes[off + i];
      }
      out.push({
        va: sliceVa + off,
        bytes: rowBytes,
        rowIndex: baseRow + Math.floor(off / BYTES_PER_ROW),
      });
    }
    return out;
  });

  function toAscii(b: number): string {
    return b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.';
  }

  function handleScroll() {
    if (containerEl) {
      scrollTop = containerEl.scrollTop;
    }
  }
</script>

<div class="hex-container">
  <div class="hex-toolbar">
    <span class="label">Segment:</span>
    <select
      value={selectedSegIdx}
      onchange={(e) => {
        selectedSegIdx = Number((e.currentTarget as HTMLSelectElement).value);
        if (containerEl) containerEl.scrollTop = 0;
        scrollTop = 0;
      }}
    >
      {#each segments as seg, i}
        <option value={i}>
          {seg.name} ({formatHex(seg.va_start)} · {seg.va_size} B · {formatPerms(seg.permissions)})
        </option>
      {/each}
    </select>
    <span class="hint">Raw binary IPC viewport (16 bytes/row)</span>
  </div>

  <div
    class="hex-viewport"
    bind:this={containerEl}
    bind:clientHeight={viewportHeight}
    onscroll={handleScroll}
  >
    <div class="spacer" style:height="{totalHeight}px">
      {#each renderedRows as row (row.va)}
        <div
          class="hex-row"
          style:transform="translateY({row.rowIndex * ROW_HEIGHT}px)"
        >
          <span class="va">{formatHex(row.va)}</span>
          <div class="hex-cols">
            {#each row.bytes as b, i}
              {@const byteAddr = row.va + i}
              <button
                class="byte"
                class:zero={b === 0}
                class:gap={i === 8}
                class:active={byteAddr === selectedAddr}
                onclick={() => onSelectAddr(byteAddr)}
              >
                {b.toString(16).padStart(2, '0')}
              </button>
            {/each}
          </div>
          <div class="ascii-col">
            {#each row.bytes as b, i}
              <span class:active={row.va + i === selectedAddr}>{toAscii(b)}</span>
            {/each}
          </div>
        </div>
      {/each}
    </div>
  </div>
</div>

<style>
  .hex-container {
    display: flex;
    flex-direction: column;
    width: 100%;
    height: 100%;
    background: var(--bg-0);
  }

  .hex-toolbar {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 6px 10px;
    background: var(--bg-1);
    border-bottom: 1px solid var(--border);
    font-size: 12px;
  }

  .label {
    color: var(--text-1);
  }

  .hint {
    margin-left: auto;
    color: var(--text-2);
    font-size: 11px;
  }

  .hex-viewport {
    position: relative;
    flex: 1;
    overflow-y: auto;
    overflow-x: auto;
    font-family: var(--font-mono);
    font-size: 12px;
  }

  .spacer {
    position: relative;
    width: 100%;
    min-width: 700px;
  }

  .hex-row {
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    height: 22px;
    line-height: 22px;
    display: flex;
    align-items: center;
    padding: 0 12px;
    gap: 16px;
    white-space: nowrap;
  }

  .hex-row:hover {
    background: var(--bg-hover);
  }

  .va {
    color: var(--text-2);
    width: 132px;
    flex-shrink: 0;
  }

  .hex-cols {
    display: flex;
    gap: 4px;
    width: 410px;
    flex-shrink: 0;
  }

  .byte {
    background: transparent;
    border: none;
    padding: 0 2px;
    font-family: var(--font-mono);
    font-size: 12px;
    color: var(--text-0);
    border-radius: 2px;
  }

  .byte.zero {
    color: #4a5263;
  }

  .byte.gap {
    margin-left: 8px;
  }

  .byte.active,
  .ascii-col span.active {
    background: var(--blue);
    color: #0e1116;
    font-weight: 700;
  }

  .ascii-col {
    color: var(--green);
    letter-spacing: 1px;
  }
</style>
