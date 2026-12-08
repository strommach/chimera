import { invoke } from '@tauri-apps/api/core';

export interface Permissions {
  read: boolean;
  write: boolean;
  execute: boolean;
}

export interface Segment {
  name: string;
  va_start: number;
  va_size: number;
  file_offset: number;
  file_size: number;
  permissions: Permissions;
}

export interface ProjectSummary {
  path: string;
  store_path: string | null;
  format: string;
  arch: string;
  endianness: string;
  image_base: number;
  entry_point: number | null;
  sha256: string;
  function_count: number;
  xref_count: number;
  string_count: number;
  total_disasm_lines: number;
  segments: Segment[];
  load_ms: number;
  analyze_ms: number;
  cached: boolean;
  can_undo: boolean;
  can_redo: boolean;
}

export interface FunctionSummary {
  entry: number;
  name: string;
  size: number;
  block_count: number;
  call_count: number;
  insn_count: number;
  color: string | null;
  comment: string | null;
}

export interface FunctionPage {
  total: number;
  items: FunctionSummary[];
}

export interface ExtractedString {
  addr: number;
  value: string;
  encoding: 'ascii' | 'utf16le';
  byte_len: number;
  section?: string;
}

export interface StringPage {
  total: number;
  items: ExtractedString[];
}

export interface XrefItem {
  from_addr: number;
  to_addr: number;
  from_func: number | null;
  kind: 'call' | 'jump' | 'data' | 'string';
  label: string;
}

export interface XrefBundle {
  addr: number;
  display_name: string | null;
  comment: string | null;
  color: string | null;
  bookmark: string | null;
  incoming: XrefItem[];
  outgoing: XrefItem[];
}

export interface MutationStatus {
  changed: boolean;
  can_undo: boolean;
  can_redo: boolean;
  total_disasm_lines: number;
}

export interface PluginRunOutput {
  hooks_executed: number;
  logs: string[];
  can_undo: boolean;
  can_redo: boolean;
  total_disasm_lines: number;
}

export type EdgeKind =
  | 'fallthrough'
  | 'conditional_true'
  | 'conditional_false'
  | 'unconditional'
  | 'switch';

export interface CfgInsnLine {
  addr: number;
  mnemonic: string;
  operands: string;
  flow_kind: number;
  target_addr: number;
  comment: string;
}

export interface CfgLayoutNode {
  block_start: number;
  block_end: number;
  x: number;
  y: number;
  width: number;
  height: number;
  layer: number;
  is_entry: boolean;
  lines: CfgInsnLine[];
}

export interface CfgLayoutEdge {
  from: number;
  to: number;
  kind: EdgeKind;
  is_back_edge: boolean;
  points: [number, number][];
}

export interface CfgLayout {
  func_entry: number;
  func_name: string;
  func_color: string | null;
  width: number;
  height: number;
  nodes: CfgLayoutNode[];
  edges: CfgLayoutEdge[];
}

export interface DecompiledLine {
  line_no: number;
  addr?: number;
  indent: number;
  text: string;
}

export interface DecompiledFunction {
  func_entry: number;
  func_name: string;
  signature: string;
  lines: DecompiledLine[];
  code: string;
  pcode: string;
}

export interface PatternMatch {
  addr: number;
  segment: string;
  matched_bytes: number[];
}

export const enum RowKind {
  Blank = 0,
  FuncHeader = 1,
  BlockLabel = 2,
  Instruction = 3,
}

export const enum FlowTag {
  Next = 0,
  UnconditionalBranch = 1,
  ConditionalBranch = 2,
  Call = 3,
  IndirectBranch = 4,
  IndirectCall = 5,
  Return = 6,
  Trap = 7,
}

export interface DisasmRow {
  lineIndex: number;
  kind: RowKind;
  flow: FlowTag;
  addr: number;
  targetAddr: number;
  bytesHex: string;
  primary: string;
  secondary: string;
  comment: string;
  color: string;
}

export interface DisasmViewportFrame {
  totalLines: number;
  startLine: number;
  rows: DisasmRow[];
}

export interface HexViewportFrame {
  va: number;
  bytes: Uint8Array;
}

const decoder = new TextDecoder();

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

async function apiJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    const text = await res.text().catch(() => res.statusText);
    throw new Error(text || `HTTP ${res.status}`);
  }
  return (await res.json()) as T;
}

async function apiBytes(url: string): Promise<ArrayBuffer> {
  const res = await fetch(url);
  if (!res.ok) {
    const text = await res.text().catch(() => res.statusText);
    throw new Error(text || `HTTP ${res.status}`);
  }
  return res.arrayBuffer();
}

export function formatHex(addr: number, width = 8): string {
  return '0x' + Math.max(0, addr).toString(16).padStart(width, '0');
}

export function formatPerms(p: Permissions): string {
  return `${p.read ? 'r' : '-'}${p.write ? 'w' : '-'}${p.execute ? 'x' : '-'}`;
}

export async function getSessionStatus(): Promise<ProjectSummary | null> {
  if (isTauriRuntime()) return null;
  return apiJson<ProjectSummary | null>('/api/status');
}

export async function openTarget(
  path: string,
  arch?: string | null,
  raw = false,
  base = 0,
): Promise<ProjectSummary> {
  const payload = { path, arch: arch || null, raw, base };
  if (isTauriRuntime()) {
    return invoke<ProjectSummary>('open_target', payload);
  }
  return apiJson<ProjectSummary>('/api/open_target', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export async function saveProject(path: string): Promise<string> {
  if (isTauriRuntime()) {
    return invoke<string>('save_project', { path });
  }
  return apiJson<string>('/api/save_project', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ path }),
  });
}

export async function listFunctions(
  filter = '',
  offset = 0,
  limit = 250,
): Promise<FunctionPage> {
  if (isTauriRuntime()) {
    return invoke<FunctionPage>('list_functions', {
      filter: filter || null,
      offset,
      limit,
    });
  }
  const qs = new URLSearchParams({
    offset: String(offset),
    limit: String(limit),
  });
  if (filter) qs.set('filter', filter);
  return apiJson<FunctionPage>(`/api/functions?${qs.toString()}`);
}

export async function listStrings(
  filter = '',
  offset = 0,
  limit = 250,
): Promise<StringPage> {
  if (isTauriRuntime()) {
    return invoke<StringPage>('list_strings', {
      filter: filter || null,
      offset,
      limit,
    });
  }
  const qs = new URLSearchParams({
    offset: String(offset),
    limit: String(limit),
  });
  if (filter) qs.set('filter', filter);
  return apiJson<StringPage>(`/api/strings?${qs.toString()}`);
}

export async function getXrefs(addr: number): Promise<XrefBundle> {
  if (isTauriRuntime()) {
    return invoke<XrefBundle>('get_xrefs', { addr });
  }
  return apiJson<XrefBundle>(`/api/xrefs?addr=${addr}`);
}

export async function lineForAddress(addr: number): Promise<number | null> {
  if (isTauriRuntime()) {
    return invoke<number | null>('line_for_address', { addr });
  }
  return apiJson<number | null>(`/api/line_for_address?addr=${addr}`);
}

export async function applyAnnotation(
  kind: 'rename' | 'comment' | 'color' | 'bookmark',
  addr: number,
  value: string | null,
): Promise<MutationStatus> {
  const payload = { kind, addr, value };
  if (isTauriRuntime()) {
    return invoke<MutationStatus>('apply_annotation', payload);
  }
  return apiJson<MutationStatus>('/api/annotation', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export async function undoAnnotation(): Promise<MutationStatus> {
  if (isTauriRuntime()) {
    return invoke<MutationStatus>('undo_annotation');
  }
  return apiJson<MutationStatus>('/api/undo', { method: 'POST' });
}

export async function redoAnnotation(): Promise<MutationStatus> {
  if (isTauriRuntime()) {
    return invoke<MutationStatus>('redo_annotation');
  }
  return apiJson<MutationStatus>('/api/redo', { method: 'POST' });
}

export async function runLuaScript(path: string): Promise<PluginRunOutput> {
  if (isTauriRuntime()) {
    return invoke<PluginRunOutput>('run_lua_script', { path });
  }
  return apiJson<PluginRunOutput>('/api/run_lua', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ path }),
  });
}

export async function getFunctionCfg(addr: number): Promise<CfgLayout | null> {
  if (isTauriRuntime()) {
    return invoke<CfgLayout | null>('get_function_cfg', { addr });
  }
  return apiJson<CfgLayout | null>(`/api/cfg?addr=${addr}`);
}

export async function decompileFunction(addr: number): Promise<DecompiledFunction | null> {
  if (isTauriRuntime()) {
    return invoke<DecompiledFunction | null>('decompile_function', { addr });
  }
  return apiJson<DecompiledFunction | null>(`/api/decompile?addr=${addr}`);
}

export async function searchBytesPattern(
  pattern: string,
  limit = 200,
): Promise<PatternMatch[]> {
  if (isTauriRuntime()) {
    return invoke<PatternMatch[]>('search_bytes_pattern', { pattern, limit });
  }
  const qs = new URLSearchParams({ pattern, limit: String(limit) });
  return apiJson<PatternMatch[]>(`/api/search_pattern?${qs.toString()}`);
}

/**
 * Fetches a virtualized disassembly slice over raw binary IPC (Tauri or HTTP) and decodes via DataView.
 */
export async function readDisasmSlice(
  startLine: number,
  count: number,
): Promise<DisasmViewportFrame> {
  const buf = isTauriRuntime()
    ? await invoke<ArrayBuffer>('read_disasm_slice', { startLine, count })
    : await apiBytes(`/api/disasm_slice?start_line=${startLine}&count=${count}`);
  return decodeDisasmFrame(buf);
}

export function decodeDisasmFrame(buf: ArrayBuffer): DisasmViewportFrame {
  const view = new DataView(buf);
  const raw = new Uint8Array(buf);
  const totalLines = view.getUint32(0, true);
  const startLine = view.getUint32(4, true);
  const rowCount = view.getUint32(8, true);

  let off = 12;
  const rows: DisasmRow[] = new Array(rowCount);

  for (let i = 0; i < rowCount; i++) {
    const kind = view.getUint8(off) as RowKind;
    const flow = view.getUint8(off + 1) as FlowTag;
    const bytesLen = view.getUint8(off + 2);
    const addr = Number(view.getBigUint64(off + 4, true));
    const targetAddr = Number(view.getBigUint64(off + 12, true));
    off += 20;

    let bytesHex = '';
    for (let b = 0; b < bytesLen; b++) {
      if (b > 0) bytesHex += ' ';
      bytesHex += raw[off + b].toString(16).padStart(2, '0');
    }
    off += bytesLen;

    const primaryLen = view.getUint16(off, true);
    off += 2;
    const primary = decoder.decode(raw.subarray(off, off + primaryLen));
    off += primaryLen;

    const secondaryLen = view.getUint16(off, true);
    off += 2;
    const secondary = decoder.decode(raw.subarray(off, off + secondaryLen));
    off += secondaryLen;

    const commentLen = view.getUint16(off, true);
    off += 2;
    const comment = decoder.decode(raw.subarray(off, off + commentLen));
    off += commentLen;

    const colorLen = view.getUint8(off);
    off += 1;
    const color = colorLen > 0 ? decoder.decode(raw.subarray(off, off + colorLen)) : '';
    off += colorLen;

    rows[i] = {
      lineIndex: startLine + i,
      kind,
      flow,
      addr,
      targetAddr,
      bytesHex,
      primary,
      secondary,
      comment,
      color,
    };
  }

  return { totalLines, startLine, rows };
}

/**
 * Fetches raw memory bytes over raw binary IPC (Tauri or HTTP) for the virtualized hex viewer.
 */
export async function readHexSlice(va: number, len: number): Promise<HexViewportFrame> {
  const buf = isTauriRuntime()
    ? await invoke<ArrayBuffer>('read_hex_slice', { va, len })
    : await apiBytes(`/api/hex_slice?va=${va}&len=${len}`);
  const view = new DataView(buf);
  const actualVa = Number(view.getBigUint64(0, true));
  const byteLen = view.getUint32(8, true);
  return {
    va: actualVa,
    bytes: new Uint8Array(buf, 16, byteLen),
  };
}
