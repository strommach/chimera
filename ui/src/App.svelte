<script lang="ts">
  import { onMount } from 'svelte';
  import { open as openDialog, save as saveDialog } from '@tauri-apps/plugin-dialog';
  import CfgView from './components/CfgView.svelte';
  import DecompilerView from './components/DecompilerView.svelte';
  import DisasmView from './components/DisasmView.svelte';
  import HexView from './components/HexView.svelte';
  import InspectorPanel from './components/InspectorPanel.svelte';
  import Sidebar from './components/Sidebar.svelte';
  import {
    applyAnnotation,
    formatHex,
    getSessionStatus,
    getXrefs,
    isTauriRuntime,
    lineForAddress,
    listFunctions,
    listStrings,
    openTarget,
    redoAnnotation,
    runLuaScript,
    saveProject,
    undoAnnotation,
    type ExtractedString,
    type FunctionSummary,
    type ProjectSummary,
    type XrefBundle,
  } from './lib/ipc';

  let summary = $state<ProjectSummary | null>(null);
  let loading = $state(false);
  let errorMsg = $state<string | null>(null);
  let statusMsg = $state('Open an ELF, Mach-O, PE, or .chimera project to begin.');

  let activeView = $state<'disasm' | 'hex' | 'cfg' | 'decomp'>('disasm');
  let selectedAddr = $state(0);
  let targetLine = $state<number | null>(null);
  let refreshTick = $state(0);

  let functions = $state<FunctionSummary[]>([]);
  let totalFunctions = $state(0);
  let strings = $state<ExtractedString[]>([]);
  let totalStrings = $state(0);
  let funcFilter = $state('');
  let strFilter = $state('');

  let xrefs = $state<XrefBundle | null>(null);
  let pluginLogs = $state<string[]>([]);
  let archHint = $state('');

  // Navigation history
  let navHistory = $state<number[]>([]);
  let navIndex = $state(-1);

  // Modal state
  type ModalKind = 'goto' | 'rename' | 'comment' | 'open_path' | 'save_path' | 'run_lua_path' | null;
  let modalKind = $state<ModalKind>(null);
  let modalInput = $state('');
  let modalInputEl: HTMLInputElement | undefined = $state();

  // In Web UI mode (`chimera serve <binary>`), hydrate an already-open backend session on mount.
  onMount(() => {
    if (isTauriRuntime()) return;
    void (async () => {
      try {
        const existing = await getSessionStatus();
        if (existing) {
          summary = existing;
          await refreshLists();
          const startAddr = existing.entry_point ?? functions[0]?.entry ?? existing.image_base;
          await navigateTo(startAddr, true);
          refreshTick += 1;
          statusMsg = `Connected to Web UI session (${existing.format} ${existing.arch}, ${existing.function_count} functions)`;
        }
      } catch (err) {
        errorMsg = String(err);
      }
    })();
  });

  $effect(() => {
    if (modalKind !== null && modalInputEl) {
      modalInputEl.focus();
      modalInputEl.select();
    }
  });

  async function refreshLists() {
    if (!summary) return;
    const [fnPage, strPage] = await Promise.all([
      listFunctions(funcFilter, 0, 500),
      listStrings(strFilter, 0, 500),
    ]);
    functions = fnPage.items;
    totalFunctions = fnPage.total;
    strings = strPage.items;
    totalStrings = strPage.total;
  }

  async function refreshSelectionXrefs(addr: number) {
    if (!summary || addr <= 0) {
      xrefs = null;
      return;
    }
    try {
      xrefs = await getXrefs(addr);
    } catch {
      xrefs = null;
    }
  }

  async function loadTargetPath(path: string) {
    loading = true;
    errorMsg = null;
    statusMsg = `Loading and analyzing ${path}...`;
    try {
      const res = await openTarget(path, archHint || null, false, 0);
      summary = res;
      navHistory = [];
      navIndex = -1;
      pluginLogs = [];
      await refreshLists();

      const startAddr = res.entry_point ?? functions[0]?.entry ?? res.image_base;
      await navigateTo(startAddr, true);
      refreshTick += 1;
      statusMsg = res.cached
        ? `Loaded cached project (${res.format} ${res.arch}) in ${res.load_ms.toFixed(1)} ms`
        : `Analyzed ${res.function_count} functions (${res.format} ${res.arch}) in ${res.analyze_ms.toFixed(1)} ms`;
    } catch (err) {
      errorMsg = String(err);
      statusMsg = 'Failed to open binary.';
    } finally {
      loading = false;
    }
  }

  async function handleOpenDialog() {
    if (!isTauriRuntime()) {
      openModal('open_path');
      return;
    }
    try {
      const picked = await openDialog({
        multiple: false,
        title: 'Open Binary or .chimera Project',
      });
      if (typeof picked === 'string' && picked.length > 0) {
        await loadTargetPath(picked);
      }
    } catch (err) {
      errorMsg = String(err);
    }
  }

  async function saveToPath(dest: string) {
    if (!summary) return;
    try {
      const saved = await saveProject(dest);
      summary = { ...summary, store_path: saved };
      statusMsg = `Saved project to ${saved}`;
    } catch (err) {
      errorMsg = String(err);
    }
  }

  async function handleSaveDialog() {
    if (!summary) return;
    if (!isTauriRuntime()) {
      openModal('save_path');
      return;
    }
    try {
      const defaultPath = summary.store_path ?? `${summary.path}.chimera`;
      const picked = await saveDialog({
        title: 'Save Chimera Project Database',
        defaultPath,
        filters: [{ name: 'Chimera Project', extensions: ['chimera'] }],
      });
      if (typeof picked === 'string' && picked.length > 0) {
        await saveToPath(picked);
      }
    } catch (err) {
      errorMsg = String(err);
    }
  }

  async function runPluginPath(scriptPath: string) {
    if (!summary) return;
    try {
      const out = await runLuaScript(scriptPath);
      pluginLogs = [...pluginLogs, ...out.logs];
      summary = {
        ...summary,
        can_undo: out.can_undo,
        can_redo: out.can_redo,
        total_disasm_lines: out.total_disasm_lines,
      };
      await refreshLists();
      await refreshSelectionXrefs(selectedAddr);
      refreshTick += 1;
      statusMsg = `Executed ${out.hooks_executed} Luau hook(s) from ${scriptPath}`;
    } catch (err) {
      errorMsg = String(err);
    }
  }

  async function handleRunPlugin() {
    if (!summary) return;
    if (!isTauriRuntime()) {
      openModal('run_lua_path');
      return;
    }
    try {
      const picked = await openDialog({
        multiple: false,
        title: 'Run Sandboxed Luau Plugin',
        filters: [{ name: 'Luau / Lua Script', extensions: ['lua', 'luau'] }],
      });
      if (typeof picked === 'string' && picked.length > 0) {
        await runPluginPath(picked);
      }
    } catch (err) {
      errorMsg = String(err);
    }
  }

  async function selectAddr(addr: number) {
    selectedAddr = addr;
    await refreshSelectionXrefs(addr);
  }

  async function navigateTo(addr: number, pushHistory = true) {
    if (!summary) return;
    if (pushHistory && (navIndex < 0 || navHistory[navIndex] !== addr)) {
      navHistory = [...navHistory.slice(0, navIndex + 1), addr];
      navIndex = navHistory.length - 1;
    }
    selectedAddr = addr;
    const line = await lineForAddress(addr);
    if (line !== null) {
      if (activeView === 'hex') {
        activeView = 'disasm';
      }
      // Force effect trigger even if jumping back to same line index.
      targetLine = null;
      queueMicrotask(() => {
        targetLine = line;
      });
    } else {
      activeView = 'hex';
    }
    await refreshSelectionXrefs(addr);
  }

  async function navBack() {
    if (navIndex > 0) {
      navIndex -= 1;
      await navigateTo(navHistory[navIndex], false);
    }
  }

  async function navForward() {
    if (navIndex + 1 < navHistory.length) {
      navIndex += 1;
      await navigateTo(navHistory[navIndex], false);
    }
  }

  async function handleAnnotation(
    kind: 'rename' | 'comment' | 'color' | 'bookmark',
    value: string | null,
  ) {
    if (!summary || selectedAddr <= 0) return;
    try {
      const st = await applyAnnotation(kind, selectedAddr, value);
      summary = {
        ...summary,
        can_undo: st.can_undo,
        can_redo: st.can_redo,
        total_disasm_lines: st.total_disasm_lines,
      };
      await refreshLists();
      await refreshSelectionXrefs(selectedAddr);
      refreshTick += 1;
    } catch (err) {
      errorMsg = String(err);
    }
  }

  async function handleUndo() {
    if (!summary || !summary.can_undo) return;
    const st = await undoAnnotation();
    summary = { ...summary, can_undo: st.can_undo, can_redo: st.can_redo };
    await refreshLists();
    await refreshSelectionXrefs(selectedAddr);
    refreshTick += 1;
  }

  async function handleRedo() {
    if (!summary || !summary.can_redo) return;
    const st = await redoAnnotation();
    summary = { ...summary, can_undo: st.can_undo, can_redo: st.can_redo };
    await refreshLists();
    await refreshSelectionXrefs(selectedAddr);
    refreshTick += 1;
  }

  function openModal(kind: ModalKind) {
    modalKind = kind;
    if (kind === 'rename') {
      modalInput = xrefs?.display_name ?? '';
    } else if (kind === 'comment') {
      modalInput = xrefs?.comment ?? '';
    } else if (kind === 'goto') {
      modalInput = selectedAddr > 0 ? formatHex(selectedAddr) : '0x';
    } else if (kind === 'open_path') {
      modalInput = '/bin/ls';
    } else if (kind === 'save_path') {
      modalInput = summary?.store_path ?? (summary ? `${summary.path}.chimera` : 'analysis.chimera');
    } else if (kind === 'run_lua_path') {
      modalInput = './plugins/find_crypto_constants.lua';
    }
  }

  async function submitModal() {
    const kind = modalKind;
    const val = modalInput.trim();
    modalKind = null;
    if (!kind) return;

    if (kind === 'open_path' && val) {
      await loadTargetPath(val);
    } else if (kind === 'save_path' && val) {
      await saveToPath(val);
    } else if (kind === 'run_lua_path' && val) {
      await runPluginPath(val);
    } else if (kind === 'goto' && val) {
      const parsed = val.startsWith('0x') || val.startsWith('0X')
        ? parseInt(val.slice(2), 16)
        : parseInt(val, 16);
      if (!Number.isNaN(parsed)) {
        await navigateTo(parsed, true);
      }
    } else if (kind === 'rename') {
      await handleAnnotation('rename', val || null);
    } else if (kind === 'comment') {
      await handleAnnotation('comment', val || null);
    }
  }

  function handleGlobalKeydown(e: KeyboardEvent) {
    if (modalKind !== null) {
      if (e.key === 'Escape') {
        modalKind = null;
      }
      return;
    }

    const tag = (e.target as HTMLElement | null)?.tagName;
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;

    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'z') {
      e.preventDefault();
      if (e.shiftKey) void handleRedo();
      else void handleUndo();
      return;
    }

    if (!summary) return;
    if (e.key === 'g' || e.key === 'G') {
      e.preventDefault();
      openModal('goto');
    } else if (e.key === 'n' || e.key === 'N') {
      e.preventDefault();
      openModal('rename');
    } else if (e.key === ';') {
      e.preventDefault();
      openModal('comment');
    } else if (e.key === 'Escape') {
      e.preventDefault();
      void navBack();
    } else if (e.key === '1') {
      activeView = 'disasm';
    } else if (e.key === '2') {
      activeView = 'hex';
    } else if (e.key === '3') {
      activeView = 'cfg';
    } else if (e.key === '4') {
      activeView = 'decomp';
    } else if (e.key === 'Tab') {
      e.preventDefault();
      activeView = activeView === 'decomp' ? 'disasm' : 'decomp';
    } else if (e.key === ' ') {
      e.preventDefault();
      activeView = activeView === 'cfg' ? 'disasm' : 'cfg';
    }
  }
</script>

<svelte:window onkeydown={handleGlobalKeydown} />

<div class="shell">
  <header class="toolbar">
    <div class="brand">CHIMERA</div>
    <button class="primary" onclick={handleOpenDialog} disabled={loading}>Open…</button>
    <button onclick={() => openModal('open_path')} disabled={loading}>Open Path</button>
    <button onclick={handleSaveDialog} disabled={!summary}>Save .chimera</button>

    <div class="sep"></div>

    <select bind:value={archHint} title="Architecture slice hint for Fat Mach-O">
      <option value="">Arch: Auto</option>
      <option value="aarch64">AArch64</option>
      <option value="x86_64">x86_64</option>
      <option value="x86">x86</option>
    </select>

    <div class="sep"></div>

    <button onclick={navBack} disabled={navIndex <= 0} title="Back (Esc)">←</button>
    <button
      onclick={navForward}
      disabled={navIndex + 1 >= navHistory.length}
      title="Forward"
    >
      →
    </button>
    <button onclick={() => openModal('goto')} disabled={!summary}>Goto (G)</button>

    <div class="sep"></div>

    <button onclick={handleUndo} disabled={!summary?.can_undo}>Undo</button>
    <button onclick={handleRedo} disabled={!summary?.can_redo}>Redo</button>
    <button onclick={handleRunPlugin} disabled={!summary}>Run Luau…</button>

    <div class="view-switcher">
      <button
        class:active={activeView === 'disasm'}
        onclick={() => (activeView = 'disasm')}
        disabled={!summary}
      >
        Disassembly (1)
      </button>
      <button
        class:active={activeView === 'hex'}
        onclick={() => (activeView = 'hex')}
        disabled={!summary}
      >
        Hex (2)
      </button>
      <button
        class:active={activeView === 'cfg'}
        onclick={() => (activeView = 'cfg')}
        disabled={!summary}
        title="Toggle Graph View (3 or Space)"
      >
        Graph (3)
      </button>
      <button
        class:active={activeView === 'decomp'}
        onclick={() => (activeView = 'decomp')}
        disabled={!summary}
        title="Toggle Decompiler (4 or Tab)"
      >
        Decompiler (4)
      </button>
    </div>
  </header>

  {#if errorMsg}
    <div class="error-banner">
      <span>{errorMsg}</span>
      <button onclick={() => (errorMsg = null)}>Dismiss</button>
    </div>
  {/if}

  <main class="workspace">
    {#if summary}
      <Sidebar
        {functions}
        {totalFunctions}
        {strings}
        {totalStrings}
        segments={summary.segments}
        {selectedAddr}
        {funcFilter}
        {strFilter}
        onFuncFilterChange={(q) => {
          funcFilter = q;
          void refreshLists();
        }}
        onStrFilterChange={(q) => {
          strFilter = q;
          void refreshLists();
        }}
        onSelectFunction={(entry) => void navigateTo(entry, true)}
        onSelectString={(addr) => {
          activeView = 'hex';
          void selectAddr(addr);
        }}
        onSelectSegment={(va) => {
          activeView = 'hex';
          void selectAddr(va);
        }}
      />

      <section class="center-pane">
        {#if activeView === 'disasm'}
          <DisasmView
            totalLines={summary.total_disasm_lines}
            {selectedAddr}
            {targetLine}
            {refreshTick}
            onSelectAddr={(addr) => void selectAddr(addr)}
            onNavigateAddr={(addr) => void navigateTo(addr, true)}
          />
        {:else if activeView === 'cfg'}
          <CfgView
            {selectedAddr}
            {refreshTick}
            onSelectAddr={(addr) => void selectAddr(addr)}
            onNavigateAddr={(addr) => void navigateTo(addr, true)}
          />
        {:else if activeView === 'decomp'}
          <DecompilerView
            {selectedAddr}
            {refreshTick}
            onSelectAddr={(addr) => void selectAddr(addr)}
          />
        {:else}
          <HexView
            segments={summary.segments}
            {selectedAddr}
            onSelectAddr={(addr) => void selectAddr(addr)}
          />
        {/if}
      </section>

      <InspectorPanel
        {xrefs}
        {pluginLogs}
        onNavigate={(addr) => void navigateTo(addr, true)}
        onRequestRename={() => openModal('rename')}
        onRequestComment={() => openModal('comment')}
        onSetColor={(hex) => void handleAnnotation('color', hex)}
      />
    {:else}
      <div class="welcome">
        <h1>Chimera</h1>
        <p>Rust-powered reverse engineering suite · Zero-copy binary IPC · Sandboxed Luau</p>
        <div class="welcome-actions">
          <button class="primary" onclick={handleOpenDialog}>Open Binary or .chimera…</button>
          <button onclick={() => openModal('open_path')}>Open by Path (e.g. /bin/ls)</button>
        </div>
      </div>
    {/if}
  </main>

  <footer class="statusbar">
    <span>{statusMsg}</span>
    {#if summary}
      <span class="meta-right">
        {summary.format} · {summary.arch} · {summary.function_count} funcs · {summary.xref_count} xrefs ·
        {summary.string_count} strings · {formatHex(selectedAddr)}
      </span>
    {/if}
  </footer>
</div>

{#if modalKind !== null}
  <div class="modal-backdrop" role="presentation" onclick={() => (modalKind = null)}>
    <div
      class="modal"
      role="dialog"
      tabindex="-1"
      onclick={(e) => e.stopPropagation()}
      onkeydown={(e) => e.key === 'Escape' && (modalKind = null)}
    >
      <div class="modal-title">
        {#if modalKind === 'goto'}Go to Virtual Address (Hex)
        {:else if modalKind === 'rename'}Rename {formatHex(selectedAddr)}
        {:else if modalKind === 'comment'}Comment at {formatHex(selectedAddr)}
        {:else if modalKind === 'open_path'}Open Binary or .chimera Path
        {:else if modalKind === 'save_path'}Save .chimera Project Path
        {:else if modalKind === 'run_lua_path'}Run Sandboxed Luau Script Path
        {/if}
      </div>
      <form
        onsubmit={(e) => {
          e.preventDefault();
          void submitModal();
        }}
      >
        <input
          type="text"
          bind:this={modalInputEl}
          bind:value={modalInput}
          placeholder={modalKind === 'goto' ? '0x100000700' : ''}
        />
        <div class="modal-actions">
          <button type="button" onclick={() => (modalKind = null)}>Cancel</button>
          <button type="submit" class="primary">Apply</button>
        </div>
      </form>
    </div>
  </div>
{/if}

<style>
  .shell {
    display: flex;
    flex-direction: column;
    width: 100%;
    height: 100%;
  }

  .toolbar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 10px;
    background: var(--bg-1);
    border-bottom: 1px solid var(--border);
  }

  .brand {
    font-family: var(--font-mono);
    font-weight: 800;
    letter-spacing: 0.12em;
    color: var(--blue);
    margin-right: 8px;
  }

  .sep {
    width: 1px;
    height: 18px;
    background: var(--border);
    margin: 0 2px;
  }

  .view-switcher {
    margin-left: auto;
    display: flex;
    gap: 4px;
  }

  .view-switcher button.active {
    background: #2b4b73;
    border-color: var(--blue);
  }

  .error-banner {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 6px 12px;
    background: #47242a;
    color: #f4b7bd;
    border-bottom: 1px solid var(--red);
    font-size: 12px;
  }

  .workspace {
    flex: 1;
    min-height: 0;
    display: flex;
    overflow: hidden;
  }

  .center-pane {
    flex: 1;
    min-width: 0;
    height: 100%;
    overflow: hidden;
  }

  .welcome {
    margin: auto;
    text-align: center;
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 32px;
  }

  .welcome h1 {
    font-family: var(--font-mono);
    font-size: 28px;
    letter-spacing: 0.14em;
    color: var(--blue);
  }

  .welcome p {
    color: var(--text-1);
  }

  .welcome-actions {
    display: flex;
    justify-content: center;
    gap: 10px;
    margin-top: 8px;
  }

  .statusbar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 4px 10px;
    background: var(--bg-1);
    border-top: 1px solid var(--border);
    font-size: 11px;
    color: var(--text-1);
  }

  .meta-right {
    font-family: var(--font-mono);
    color: var(--text-0);
  }

  .modal-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.55);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 100;
  }

  .modal {
    width: 420px;
    background: var(--bg-1);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 16px;
    display: flex;
    flex-direction: column;
    gap: 12px;
    box-shadow: 0 12px 32px rgba(0, 0, 0, 0.45);
  }

  .modal-title {
    font-weight: 600;
    color: var(--text-0);
  }

  .modal form {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .modal input {
    width: 100%;
    padding: 7px 10px;
  }

  .modal-actions {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
</style>
