<script lang="ts">
  import {
    formatHex,
    formatPerms,
    type ExtractedString,
    type FunctionSummary,
    type Segment,
  } from '../lib/ipc';

  interface Props {
    functions: FunctionSummary[];
    totalFunctions: number;
    strings: ExtractedString[];
    totalStrings: number;
    segments: Segment[];
    selectedAddr: number;
    funcFilter: string;
    strFilter: string;
    onFuncFilterChange: (q: string) => void;
    onStrFilterChange: (q: string) => void;
    onSelectFunction: (entry: number) => void;
    onSelectString: (addr: number) => void;
    onSelectSegment: (va: number) => void;
  }

  let {
    functions,
    totalFunctions,
    strings,
    totalStrings,
    segments,
    selectedAddr,
    funcFilter,
    strFilter,
    onFuncFilterChange,
    onStrFilterChange,
    onSelectFunction,
    onSelectString,
    onSelectSegment,
  }: Props = $props();

  let activeTab = $state<'functions' | 'strings' | 'segments'>('functions');
</script>

<aside class="sidebar">
  <div class="tabs">
    <button
      class:active={activeTab === 'functions'}
      onclick={() => (activeTab = 'functions')}
    >
      Functions ({totalFunctions})
    </button>
    <button
      class:active={activeTab === 'strings'}
      onclick={() => (activeTab = 'strings')}
    >
      Strings ({totalStrings})
    </button>
    <button
      class:active={activeTab === 'segments'}
      onclick={() => (activeTab = 'segments')}
    >
      Segs ({segments.length})
    </button>
  </div>

  {#if activeTab === 'functions'}
    <div class="search-box">
      <input
        type="text"
        placeholder="Filter functions or hex addr..."
        value={funcFilter}
        oninput={(e) => onFuncFilterChange((e.currentTarget as HTMLInputElement).value)}
      />
    </div>
    <div class="list">
      {#each functions as fn (fn.entry)}
        <button
          class="list-item"
          class:selected={fn.entry === selectedAddr}
          onclick={() => onSelectFunction(fn.entry)}
        >
          <span
            class="swatch"
            style:background={fn.color || 'transparent'}
          ></span>
          <span class="item-name" title={fn.name}>{fn.name}</span>
          <span class="item-meta">{formatHex(fn.entry, 6)}</span>
        </button>
      {/each}
    </div>
  {:else if activeTab === 'strings'}
    <div class="search-box">
      <input
        type="text"
        placeholder="Filter extracted strings..."
        value={strFilter}
        oninput={(e) => onStrFilterChange((e.currentTarget as HTMLInputElement).value)}
      />
    </div>
    <div class="list">
      {#each strings as s (s.addr)}
        <button
          class="list-item"
          class:selected={s.addr === selectedAddr}
          onclick={() => onSelectString(s.addr)}
        >
          <span class="item-name str-val" title={s.value}>"{s.value}"</span>
          <span class="item-meta">{formatHex(s.addr, 6)}</span>
        </button>
      {/each}
    </div>
  {:else}
    <div class="list">
      {#each segments as seg (seg.va_start)}
        <button class="list-item seg-item" onclick={() => onSelectSegment(seg.va_start)}>
          <span class="item-name">{seg.name}</span>
          <span class="perm">{formatPerms(seg.permissions)}</span>
          <span class="item-meta">{formatHex(seg.va_start, 6)}</span>
        </button>
      {/each}
    </div>
  {/if}
</aside>

<style>
  .sidebar {
    width: 280px;
    min-width: 220px;
    height: 100%;
    display: flex;
    flex-direction: column;
    background: var(--bg-1);
    border-right: 1px solid var(--border);
  }

  .tabs {
    display: flex;
    border-bottom: 1px solid var(--border);
  }

  .tabs button {
    flex: 1;
    border: none;
    border-radius: 0;
    background: transparent;
    color: var(--text-1);
    padding: 8px 4px;
    font-size: 11px;
    font-weight: 600;
  }

  .tabs button.active {
    color: var(--text-0);
    background: var(--bg-2);
    border-bottom: 2px solid var(--blue);
  }

  .search-box {
    padding: 8px;
    border-bottom: 1px solid var(--border);
  }

  .search-box input {
    width: 100%;
  }

  .list {
    flex: 1;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
  }

  .list-item {
    display: flex;
    align-items: center;
    gap: 6px;
    width: 100%;
    text-align: left;
    border: none;
    border-radius: 0;
    background: transparent;
    padding: 5px 10px;
    font-family: var(--font-mono);
    font-size: 11.5px;
    color: var(--text-0);
  }

  .list-item:hover {
    background: var(--bg-hover);
  }

  .list-item.selected {
    background: var(--bg-selected);
  }

  .swatch {
    width: 6px;
    height: 12px;
    border-radius: 2px;
    flex-shrink: 0;
  }

  .item-name {
    flex: 1;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .str-val {
    color: var(--green);
  }

  .perm {
    color: var(--orange);
    font-size: 10.5px;
  }

  .item-meta {
    color: var(--text-2);
    font-size: 10.5px;
    flex-shrink: 0;
  }
</style>
