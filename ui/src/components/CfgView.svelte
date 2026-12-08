<script lang="ts">
  import {
    FlowTag,
    formatHex,
    getFunctionCfg,
    type CfgLayout,
    type CfgLayoutEdge,
    type CfgLayoutNode,
  } from '../lib/ipc';

  const HEADER_H = 24;
  const PAD_X = 12;
  const PAD_Y = 8;
  const LINE_H = 18;
  const MIN_SCALE = 0.15;
  const MAX_SCALE = 2.5;
  const MINIMAP_W = 190;
  const MINIMAP_H = 135;

  interface Props {
    selectedAddr: number;
    refreshTick: number;
    onSelectAddr: (addr: number) => void;
    onNavigateAddr: (addr: number) => void;
  }

  let { selectedAddr, refreshTick, onSelectAddr, onNavigateAddr }: Props = $props();

  let hostEl: HTMLDivElement | undefined = $state();
  let canvasEl: HTMLCanvasElement | undefined = $state();
  let minimapEl: HTMLCanvasElement | undefined = $state();

  let width = $state(800);
  let height = $state(600);
  let layout = $state<CfgLayout | null>(null);
  let lastFuncEntry = $state<number | null>(null);
  let loadSeq = 0;

  // Camera transform: screen = world * scale + offset
  let scale = $state(1.0);
  let offsetX = $state(0);
  let offsetY = $state(0);

  let isPanning = $state(false);
  let didDrag = false;
  let panStartX = 0;
  let panStartY = 0;
  let panOriginX = 0;
  let panOriginY = 0;
  let isMinimapDragging = false;

  // Load CFG when selectedAddr moves to a different function or refreshTick bumps.
  $effect(() => {
    const addr = selectedAddr;
    const _tick = refreshTick;
    void _tick;
    const seq = ++loadSeq;
    void getFunctionCfg(addr)
      .then((res) => {
        if (seq !== loadSeq) return;
        const switchedFunc = res !== null && res.func_entry !== lastFuncEntry;
        layout = res;
        if (res && switchedFunc) {
          lastFuncEntry = res.func_entry;
          fitView(res);
        }
      })
      .catch((err) => console.error('Failed to load CFG:', err));
  });

  // Track canvas container size cleanly.
  $effect(() => {
    if (!hostEl) return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        width = Math.max(100, Math.floor(entry.contentRect.width));
        height = Math.max(100, Math.floor(entry.contentRect.height));
      }
    });
    ro.observe(hostEl);
    return () => ro.disconnect();
  });

  // Redraw main canvas & minimap reactively.
  $effect(() => {
    const g = layout;
    const _w = width;
    const _h = height;
    const _s = scale;
    const _ox = offsetX;
    const _oy = offsetY;
    const _sel = selectedAddr;
    void _w;
    void _h;
    void _s;
    void _ox;
    void _oy;
    void _sel;
    drawMain(g);
    drawMinimap(g);
  });

  export function fitView(g: CfgLayout | null = layout) {
    if (!g || g.width <= 0 || g.height <= 0) return;
    const pad = 36;
    const sx = (width - pad * 2) / g.width;
    const sy = (height - pad * 2) / g.height;
    const nextScale = Math.max(MIN_SCALE, Math.min(1.0, sx, sy));
    scale = nextScale;
    offsetX = (width - g.width * nextScale) * 0.5;
    offsetY = Math.max(24, (height - g.height * nextScale) * 0.5);
  }

  function resetZoom() {
    if (!layout) return;
    scale = 1.0;
    const entryNode = layout.nodes.find((n) => n.is_entry) ?? layout.nodes[0];
    if (entryNode) {
      offsetX = width * 0.5 - (entryNode.x + entryNode.width * 0.5);
      offsetY = 48 - entryNode.y;
    }
  }

  function centerSelected() {
    if (!layout) return;
    const node = layout.nodes.find(
      (n) => selectedAddr >= n.block_start && selectedAddr < n.block_end,
    );
    if (!node) return;
    offsetX = width * 0.5 - (node.x + node.width * 0.5) * scale;
    offsetY = height * 0.5 - (node.y + node.height * 0.5) * scale;
  }

  function screenToWorld(sx: number, sy: number): [number, number] {
    return [(sx - offsetX) / scale, (sy - offsetY) / scale];
  }

  function hitTestNode(wx: number, wy: number): CfgLayoutNode | null {
    if (!layout) return null;
    for (let i = layout.nodes.length - 1; i >= 0; i--) {
      const n = layout.nodes[i];
      if (wx >= n.x && wx <= n.x + n.width && wy >= n.y && wy <= n.y + n.height) {
        return n;
      }
    }
    return null;
  }

  function hitTestLine(node: CfgLayoutNode, wy: number) {
    const relY = wy - (node.y + HEADER_H + PAD_Y);
    if (relY < 0) return null;
    const idx = Math.floor(relY / LINE_H);
    return node.lines[idx] ?? null;
  }

  function handlePointerDown(e: PointerEvent) {
    if (e.button !== 0 || !canvasEl) return;
    isPanning = true;
    didDrag = false;
    panStartX = e.clientX;
    panStartY = e.clientY;
    panOriginX = offsetX;
    panOriginY = offsetY;
    canvasEl.setPointerCapture(e.pointerId);
  }

  function handlePointerMove(e: PointerEvent) {
    if (!isPanning) return;
    const dx = e.clientX - panStartX;
    const dy = e.clientY - panStartY;
    if (Math.abs(dx) > 3 || Math.abs(dy) > 3) {
      didDrag = true;
    }
    offsetX = panOriginX + dx;
    offsetY = panOriginY + dy;
  }

  function handlePointerUp(e: PointerEvent) {
    if (!isPanning || !canvasEl) return;
    isPanning = false;
    canvasEl.releasePointerCapture(e.pointerId);

    if (!didDrag) {
      const rect = canvasEl.getBoundingClientRect();
      const [wx, wy] = screenToWorld(e.clientX - rect.left, e.clientY - rect.top);
      const node = hitTestNode(wx, wy);
      if (node) {
        const line = hitTestLine(node, wy);
        onSelectAddr(line ? line.addr : node.block_start);
      }
    }
  }

  function handleDblClick(e: MouseEvent) {
    if (!canvasEl) return;
    const rect = canvasEl.getBoundingClientRect();
    const [wx, wy] = screenToWorld(e.clientX - rect.left, e.clientY - rect.top);
    const node = hitTestNode(wx, wy);
    if (!node) return;
    const line = hitTestLine(node, wy);
    if (line && line.target_addr > 0) {
      onNavigateAddr(line.target_addr);
    }
  }

  function handleWheel(e: WheelEvent) {
    e.preventDefault();
    if (!canvasEl) return;
    const rect = canvasEl.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    const factor = e.deltaY < 0 ? 1.12 : 1 / 1.12;
    const nextScale = Math.max(MIN_SCALE, Math.min(MAX_SCALE, scale * factor));
    const ratio = nextScale / scale;
    offsetX = mx - (mx - offsetX) * ratio;
    offsetY = my - (my - offsetY) * ratio;
    scale = nextScale;
  }

  function panFromMinimap(e: PointerEvent) {
    if (!layout || !minimapEl) return;
    const rect = minimapEl.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    const ms = Math.min((MINIMAP_W - 12) / layout.width, (MINIMAP_H - 12) / layout.height);
    const padX = (MINIMAP_W - layout.width * ms) * 0.5;
    const padY = (MINIMAP_H - layout.height * ms) * 0.5;
    const wx = (mx - padX) / ms;
    const wy = (my - padY) / ms;
    offsetX = width * 0.5 - wx * scale;
    offsetY = height * 0.5 - wy * scale;
  }

  function edgeColor(kind: CfgLayoutEdge['kind']): string {
    switch (kind) {
      case 'conditional_true':
        return '#98c379';
      case 'conditional_false':
        return '#e06c75';
      case 'unconditional':
        return '#61afef';
      case 'fallthrough':
        return '#8e98ab';
      case 'switch':
        return '#c678dd';
    }
  }

  function mnemonicColor(flow: number): string {
    switch (flow) {
      case FlowTag.Call:
      case FlowTag.IndirectCall:
        return '#61afef';
      case FlowTag.UnconditionalBranch:
      case FlowTag.ConditionalBranch:
      case FlowTag.IndirectBranch:
        return '#d19a66';
      case FlowTag.Return:
        return '#c678dd';
      case FlowTag.Trap:
        return '#e06c75';
      default:
        return '#dce2ec';
    }
  }

  function drawMain(g: CfgLayout | null) {
    if (!canvasEl) return;
    const ctx = canvasEl.getContext('2d');
    if (!ctx) return;

    const dpr = window.devicePixelRatio || 1;
    if (canvasEl.width !== Math.floor(width * dpr) || canvasEl.height !== Math.floor(height * dpr)) {
      canvasEl.width = Math.floor(width * dpr);
      canvasEl.height = Math.floor(height * dpr);
    }

    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.fillStyle = '#14171d';
    ctx.fillRect(0, 0, width, height);

    // Subtle background dot grid in screen space.
    drawGrid(ctx);

    if (!g || g.nodes.length === 0) return;

    ctx.save();
    ctx.translate(offsetX, offsetY);
    ctx.scale(scale, scale);

    // Visible world bounds for viewport culling.
    const viewLeft = -offsetX / scale - 40;
    const viewTop = -offsetY / scale - 40;
    const viewRight = (width - offsetX) / scale + 40;
    const viewBottom = (height - offsetY) / scale + 40;

    const activeBlock =
      g.nodes.find((n) => selectedAddr >= n.block_start && selectedAddr < n.block_end)
        ?.block_start ?? null;

    // 1. Draw non-highlighted edges first, then highlighted edges on top.
    for (const pass of [0, 1]) {
      for (const edge of g.edges) {
        const isActive =
          activeBlock !== null && (edge.from === activeBlock || edge.to === activeBlock);
        if ((pass === 0 && isActive) || (pass === 1 && !isActive)) continue;
        if (edge.points.length < 2) continue;

        // Edge bounding-box culling.
        let minX = Infinity;
        let minY = Infinity;
        let maxX = -Infinity;
        let maxY = -Infinity;
        for (const [px, py] of edge.points) {
          if (px < minX) minX = px;
          if (py < minY) minY = py;
          if (px > maxX) maxX = px;
          if (py > maxY) maxY = py;
        }
        if (maxX < viewLeft || minX > viewRight || maxY < viewTop || minY > viewBottom) {
          continue;
        }

        const color = edgeColor(edge.kind);
        ctx.save();
        ctx.strokeStyle = color;
        ctx.globalAlpha = isActive ? 1.0 : edge.is_back_edge ? 0.78 : 0.72;
        ctx.lineWidth = isActive ? 2.4 : 1.5;
        if (edge.kind === 'fallthrough') {
          ctx.setLineDash([5, 4]);
        }

        ctx.beginPath();
        ctx.moveTo(edge.points[0][0], edge.points[0][1]);
        for (let i = 1; i < edge.points.length; i++) {
          ctx.lineTo(edge.points[i][0], edge.points[i][1]);
        }
        ctx.stroke();

        // Draw crisp arrowhead pointing into destination block.
        const [tx, ty] = edge.points[edge.points.length - 1];
        const [px, py] = edge.points[edge.points.length - 2];
        const angle = Math.atan2(ty - py, tx - px);
        const headLen = isActive ? 8 : 6.5;
        ctx.setLineDash([]);
        ctx.fillStyle = color;
        ctx.beginPath();
        ctx.moveTo(tx, ty);
        ctx.lineTo(
          tx - headLen * Math.cos(angle - Math.PI / 6),
          ty - headLen * Math.sin(angle - Math.PI / 6),
        );
        ctx.lineTo(
          tx - headLen * Math.cos(angle + Math.PI / 6),
          ty - headLen * Math.sin(angle + Math.PI / 6),
        );
        ctx.closePath();
        ctx.fill();
        ctx.restore();
      }
    }

    // 2. Draw visible basic block nodes.
    const showText = scale >= 0.35;
    ctx.font = '12px "JetBrains Mono", "SF Mono", Menlo, monospace';
    ctx.textBaseline = 'middle';

    for (const node of g.nodes) {
      if (
        node.x + node.width < viewLeft ||
        node.x > viewRight ||
        node.y + node.height < viewTop ||
        node.y > viewBottom
      ) {
        continue;
      }

      const isSelectedBlock = node.block_start === activeBlock;

      // Drop shadow & card body.
      ctx.save();
      ctx.fillStyle = '#1e222a';
      ctx.strokeStyle = isSelectedBlock
        ? '#61afef'
        : node.is_entry
          ? g.func_color || '#61afef'
          : '#383f4e';
      ctx.lineWidth = isSelectedBlock ? 2.2 : 1.2;

      roundRect(ctx, node.x, node.y, node.width, node.height, 6);
      ctx.fill();
      ctx.stroke();

      // Header strip.
      ctx.save();
      roundRect(ctx, node.x, node.y, node.width, node.height, 6);
      ctx.clip();
      ctx.fillStyle = node.is_entry ? '#233145' : '#262b36';
      ctx.fillRect(node.x, node.y, node.width, HEADER_H);
      ctx.strokeStyle = '#323846';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(node.x, node.y + HEADER_H);
      ctx.lineTo(node.x + node.width, node.y + HEADER_H);
      ctx.stroke();

      if (showText) {
        // Header label.
        ctx.fillStyle = node.is_entry ? g.func_color || '#61afef' : '#c678dd';
        ctx.font = '600 11.5px "JetBrains Mono", "SF Mono", Menlo, monospace';
        const title = node.is_entry
          ? `${g.func_name} (${formatHex(node.block_start, 6)})`
          : `loc_${node.block_start.toString(16)}:`;
        ctx.fillText(title, node.x + PAD_X, node.y + HEADER_H * 0.5);

        // Instruction lines.
        ctx.font = '11.5px "JetBrains Mono", "SF Mono", Menlo, monospace';
        for (let i = 0; i < node.lines.length; i++) {
          const line = node.lines[i];
          const ly = node.y + HEADER_H + PAD_Y + i * LINE_H;
          const midY = ly + LINE_H * 0.5;

          if (line.addr === selectedAddr) {
            ctx.fillStyle = '#2d3b55';
            ctx.fillRect(node.x + 1, ly, node.width - 2, LINE_H);
          }

          let curX = node.x + PAD_X;
          ctx.fillStyle = '#646e82';
          const addrStr = line.addr.toString(16).padStart(8, '0');
          ctx.fillText(addrStr, curX, midY);
          curX += 70;

          ctx.fillStyle = mnemonicColor(line.flow_kind);
          ctx.fillText(line.mnemonic, curX, midY);
          curX += 68;

          if (line.operands) {
            ctx.fillStyle = line.target_addr > 0 ? '#56b6c2' : '#c8d0df';
            ctx.fillText(line.operands, curX, midY);
            curX += Math.max(100, line.operands.length * 7.2 + 10);
          }

          if (line.comment && curX < node.x + node.width - 24) {
            ctx.fillStyle = '#98c379';
            ctx.fillText(`; ${line.comment}`, curX, midY);
          }
        }
      }
      ctx.restore();
      ctx.restore();
    }

    ctx.restore();
  }

  function drawGrid(ctx: CanvasRenderingContext2D) {
    const spacing = Math.max(18, 28 * scale);
    const startX = ((offsetX % spacing) + spacing) % spacing;
    const startY = ((offsetY % spacing) + spacing) % spacing;
    ctx.fillStyle = '#252a34';
    for (let x = startX; x < width; x += spacing) {
      for (let y = startY; y < height; y += spacing) {
        ctx.fillRect(x, y, 1.5, 1.5);
      }
    }
  }

  function drawMinimap(g: CfgLayout | null) {
    if (!minimapEl) return;
    const ctx = minimapEl.getContext('2d');
    if (!ctx) return;

    const dpr = window.devicePixelRatio || 1;
    minimapEl.width = Math.floor(MINIMAP_W * dpr);
    minimapEl.height = Math.floor(MINIMAP_H * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    ctx.fillStyle = 'rgba(20, 23, 29, 0.92)';
    ctx.fillRect(0, 0, MINIMAP_W, MINIMAP_H);

    if (!g || g.nodes.length === 0) return;

    const ms = Math.min((MINIMAP_W - 12) / g.width, (MINIMAP_H - 12) / g.height);
    const padX = (MINIMAP_W - g.width * ms) * 0.5;
    const padY = (MINIMAP_H - g.height * ms) * 0.5;

    ctx.save();
    ctx.translate(padX, padY);
    ctx.scale(ms, ms);

    // Mini edges
    ctx.lineWidth = Math.max(1 / ms, 1.5);
    for (const edge of g.edges) {
      if (edge.points.length < 2) continue;
      ctx.strokeStyle = edgeColor(edge.kind);
      ctx.globalAlpha = 0.55;
      ctx.beginPath();
      ctx.moveTo(edge.points[0][0], edge.points[0][1]);
      for (let i = 1; i < edge.points.length; i++) {
        ctx.lineTo(edge.points[i][0], edge.points[i][1]);
      }
      ctx.stroke();
    }

    // Mini blocks
    ctx.globalAlpha = 1;
    for (const node of g.nodes) {
      const isSelected = selectedAddr >= node.block_start && selectedAddr < node.block_end;
      ctx.fillStyle = isSelected ? '#61afef' : node.is_entry ? '#3c5a82' : '#414a5c';
      ctx.fillRect(node.x, node.y, node.width, node.height);
    }

    // Current viewport frame
    const vx = -offsetX / scale;
    const vy = -offsetY / scale;
    const vw = width / scale;
    const vh = height / scale;
    ctx.strokeStyle = '#e5c07b';
    ctx.lineWidth = 1.5 / ms;
    ctx.fillStyle = 'rgba(229, 192, 123, 0.1)';
    ctx.fillRect(vx, vy, vw, vh);
    ctx.strokeRect(vx, vy, vw, vh);

    ctx.restore();
  }

  function roundRect(
    ctx: CanvasRenderingContext2D,
    x: number,
    y: number,
    w: number,
    h: number,
    r: number,
  ) {
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.arcTo(x + w, y, x + w, y + h, r);
    ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r);
    ctx.arcTo(x, y, x + w, y, r);
    ctx.closePath();
  }
</script>

<div class="cfg-shell" bind:this={hostEl}>
  <div class="cfg-overlay">
    {#if layout}
      <span class="cfg-title">
        {layout.func_name}
        <span class="cfg-stats">
          ({layout.nodes.length} blocks · {layout.edges.length} edges)
        </span>
      </span>
    {:else}
      <span class="cfg-title">No function selected</span>
    {/if}

    <div class="cfg-controls">
      <button onclick={() => fitView()} disabled={!layout}>Fit</button>
      <button onclick={resetZoom} disabled={!layout}>100%</button>
      <button onclick={centerSelected} disabled={!layout}>Center</button>
      <span class="zoom-pill">{Math.round(scale * 100)}%</span>
    </div>
  </div>

  <canvas
    bind:this={canvasEl}
    class="cfg-canvas"
    class:grabbing={isPanning}
    style:width="{width}px"
    style:height="{height}px"
    onpointerdown={handlePointerDown}
    onpointermove={handlePointerMove}
    onpointerup={handlePointerUp}
    ondblclick={handleDblClick}
    onwheel={handleWheel}
  ></canvas>

  {#if layout && layout.nodes.length > 0}
    <div class="minimap-box">
      <canvas
        bind:this={minimapEl}
        style:width="{MINIMAP_W}px"
        style:height="{MINIMAP_H}px"
        onpointerdown={(e) => {
          isMinimapDragging = true;
          (e.currentTarget as HTMLCanvasElement).setPointerCapture(e.pointerId);
          panFromMinimap(e);
        }}
        onpointermove={(e) => {
          if (isMinimapDragging) panFromMinimap(e);
        }}
        onpointerup={(e) => {
          isMinimapDragging = false;
          (e.currentTarget as HTMLCanvasElement).releasePointerCapture(e.pointerId);
        }}
      ></canvas>
    </div>
  {/if}
</div>

<style>
  .cfg-shell {
    position: relative;
    width: 100%;
    height: 100%;
    overflow: hidden;
    background: #14171d;
  }

  .cfg-canvas {
    display: block;
    cursor: grab;
  }

  .cfg-canvas.grabbing {
    cursor: grabbing;
  }

  .cfg-overlay {
    position: absolute;
    top: 10px;
    left: 12px;
    right: 12px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    pointer-events: none;
    z-index: 5;
  }

  .cfg-title {
    pointer-events: auto;
    background: rgba(30, 34, 42, 0.92);
    border: 1px solid var(--border);
    border-radius: 5px;
    padding: 4px 10px;
    font-family: var(--font-mono);
    font-size: 12px;
    font-weight: 600;
    color: var(--blue);
  }

  .cfg-stats {
    color: var(--text-1);
    font-weight: 400;
    margin-left: 6px;
  }

  .cfg-controls {
    pointer-events: auto;
    display: flex;
    align-items: center;
    gap: 5px;
    background: rgba(30, 34, 42, 0.92);
    border: 1px solid var(--border);
    border-radius: 5px;
    padding: 4px 6px;
  }

  .zoom-pill {
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--text-1);
    padding: 0 4px;
    min-width: 42px;
    text-align: right;
  }

  .minimap-box {
    position: absolute;
    right: 12px;
    bottom: 12px;
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow: hidden;
    box-shadow: 0 6px 20px rgba(0, 0, 0, 0.45);
    z-index: 5;
    cursor: crosshair;
  }

  .minimap-box canvas {
    display: block;
  }
</style>
