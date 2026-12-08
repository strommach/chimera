<script lang="ts">
  import { formatHex, type XrefBundle } from '../lib/ipc';

  interface Props {
    xrefs: XrefBundle | null;
    pluginLogs: string[];
    onNavigate: (addr: number) => void;
    onRequestRename: () => void;
    onRequestComment: () => void;
    onSetColor: (hex: string | null) => void;
  }

  let {
    xrefs,
    pluginLogs,
    onNavigate,
    onRequestRename,
    onRequestComment,
    onSetColor,
  }: Props = $props();

  const PALETTE = ['#e06c75', '#d19a66', '#98c379', '#61afef', '#c678dd'];
</script>

<aside class="inspector">
  <div class="section">
    <div class="section-title">Selection Inspector</div>
    {#if xrefs}
      <div class="addr-header">
        <span class="mono-addr">{formatHex(xrefs.addr)}</span>
        {#if xrefs.display_name}
          <span class="sym-name">{xrefs.display_name}</span>
        {/if}
      </div>

      {#if xrefs.bookmark}
        <div class="badge">Bookmark: {xrefs.bookmark}</div>
      {/if}
      {#if xrefs.comment}
        <div class="comment-box">; {xrefs.comment}</div>
      {/if}

      <div class="actions">
        <button onclick={onRequestRename}>Rename (N)</button>
        <button onclick={onRequestComment}>Comment (;)</button>
      </div>

      <div class="color-row">
        <span class="color-label">Highlight:</span>
        {#each PALETTE as hex}
          <button
            class="color-dot"
            class:active={xrefs.color === hex}
            style:background={hex}
            title={hex}
            onclick={() => onSetColor(xrefs.color === hex ? null : hex)}
          ></button>
        {/each}
        {#if xrefs.color}
          <button class="clear-btn" onclick={() => onSetColor(null)}>Clear</button>
        {/if}
      </div>
    {:else}
      <div class="empty">Select an address to inspect cross-references.</div>
    {/if}
  </div>

  <div class="section xrefs-sec">
    <div class="section-title">
      Incoming Xrefs ({xrefs?.incoming.length ?? 0})
    </div>
    <div class="xref-list">
      {#if xrefs && xrefs.incoming.length > 0}
        {#each xrefs.incoming as x}
          <button class="xref-row" onclick={() => onNavigate(x.from_addr)}>
            <span class="kind kind-{x.kind}">{x.kind}</span>
            <span class="xref-addr">{formatHex(x.from_addr, 6)}</span>
            <span class="xref-label">{x.label}</span>
          </button>
        {/each}
      {:else}
        <div class="empty">None</div>
      {/if}
    </div>
  </div>

  <div class="section xrefs-sec">
    <div class="section-title">
      Outgoing Xrefs ({xrefs?.outgoing.length ?? 0})
    </div>
    <div class="xref-list">
      {#if xrefs && xrefs.outgoing.length > 0}
        {#each xrefs.outgoing as x}
          <button class="xref-row" onclick={() => onNavigate(x.to_addr)}>
            <span class="kind kind-{x.kind}">{x.kind}</span>
            <span class="xref-addr">{formatHex(x.to_addr, 6)}</span>
            <span class="xref-label">{x.label}</span>
          </button>
        {/each}
      {:else}
        <div class="empty">None</div>
      {/if}
    </div>
  </div>

  <div class="section console-sec">
    <div class="section-title">Luau Plugin Console ({pluginLogs.length})</div>
    <div class="console-list">
      {#if pluginLogs.length > 0}
        {#each pluginLogs as line}
          <div class="log-line">{line}</div>
        {/each}
      {:else}
        <div class="empty">Run a Luau script to see output here.</div>
      {/if}
    </div>
  </div>
</aside>

<style>
  .inspector {
    width: 310px;
    min-width: 240px;
    height: 100%;
    display: flex;
    flex-direction: column;
    background: var(--bg-1);
    border-left: 1px solid var(--border);
    overflow: hidden;
  }

  .section {
    padding: 10px;
    border-bottom: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .xrefs-sec {
    flex: 1;
    min-height: 110px;
    overflow: hidden;
  }

  .console-sec {
    height: 150px;
    border-bottom: none;
    overflow: hidden;
  }

  .section-title {
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-1);
  }

  .addr-header {
    display: flex;
    flex-direction: column;
    gap: 2px;
    font-family: var(--font-mono);
  }

  .mono-addr {
    color: var(--blue);
    font-weight: 600;
  }

  .sym-name {
    color: var(--text-0);
    word-break: break-all;
  }

  .badge {
    font-size: 11px;
    padding: 2px 6px;
    border-radius: 3px;
    background: #2b3a4a;
    color: var(--cyan);
  }

  .comment-box {
    font-family: var(--font-mono);
    font-size: 11.5px;
    color: var(--green);
    background: var(--bg-0);
    padding: 5px 7px;
    border-radius: 4px;
    border: 1px solid var(--border);
  }

  .actions {
    display: flex;
    gap: 6px;
  }

  .color-row {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-top: 2px;
  }

  .color-label {
    font-size: 11px;
    color: var(--text-1);
  }

  .color-dot {
    width: 16px;
    height: 16px;
    padding: 0;
    border-radius: 50%;
    border: 2px solid transparent;
  }

  .color-dot.active {
    border-color: #ffffff;
  }

  .clear-btn {
    padding: 1px 6px;
    font-size: 10.5px;
  }

  .xref-list,
  .console-list {
    flex: 1;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .xref-row {
    display: flex;
    align-items: center;
    gap: 6px;
    width: 100%;
    text-align: left;
    border: none;
    background: transparent;
    padding: 3px 5px;
    font-family: var(--font-mono);
    font-size: 11px;
  }

  .xref-row:hover {
    background: var(--bg-hover);
  }

  .kind {
    font-size: 9.5px;
    font-weight: 700;
    text-transform: uppercase;
    padding: 1px 4px;
    border-radius: 3px;
    flex-shrink: 0;
  }

  .kind-call {
    background: #223854;
    color: var(--blue);
  }

  .kind-jump {
    background: #423222;
    color: var(--orange);
  }

  .kind-data {
    background: #352945;
    color: var(--purple);
  }

  .kind-string {
    background: #243b2a;
    color: var(--green);
  }

  .xref-addr {
    color: var(--text-2);
    flex-shrink: 0;
  }

  .xref-label {
    color: var(--text-0);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .log-line {
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--cyan);
    padding: 2px 0;
    border-bottom: 1px solid #242934;
    word-break: break-word;
  }

  .empty {
    color: var(--text-2);
    font-size: 11.5px;
  }
</style>
