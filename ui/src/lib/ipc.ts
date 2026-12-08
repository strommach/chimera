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

export function formatHex(addr: number, width = 8): string {
  return '0x' + Math.max(0, addr).toString(16).padStart(width, '0');
}

export function formatPerms(p: Permissions): string {
  return `${p.read ? 'r' : '-'}${p.write ? 'w' : '-'}${p.execute ? 'x' : '-'}`;
}

export async function openTarget(
  path: string,
  arch?: string | null,
  raw = false,
  base = 0,
): Promise<ProjectSummary> {
  return invoke<ProjectSummary>('open_target', {
    path,
    arch: arch || null,
    raw,
    base,
  });
}

export async function saveProject(path: string): Promise<string> {
  return invoke<string>('save_project', { path });
}

export async function listFunctions(
  filter = '',
  offset = 0,
  limit = 250,
): Promise<FunctionPage> {
  return invoke<FunctionPage>('list_functions', {
    filter: filter || null,
    offset,
    limit,
  });
}

export async function listStrings(
  filter = '',
  offset = 0,
  limit = 250,
): Promise<StringPage> {
  return invoke<StringPage>('list_strings', {
    filter: filter || null,
    offset,
    limit,
  });
}

export async function getXrefs(addr: number): Promise<XrefBundle> {
  return invoke<XrefBundle>('get_xrefs', { addr });
}

export async function lineForAddress(addr: number): Promise<number | null> {
  return invoke<number | null>('line_for_address', { addr });
}

export async function applyAnnotation(
  kind: 'rename' | 'comment' | 'color' | 'bookmark',
  addr: number,
  value: string | null,
): Promise<MutationStatus> {
  return invoke<MutationStatus>('apply_annotation', { kind, addr, value });
}

export async function undoAnnotation(): Promise<MutationStatus> {
  return invoke<MutationStatus>('undo_annotation');
}

export async function redoAnnotation(): Promise<MutationStatus> {
  return invoke<MutationStatus>('redo_annotation');
}

export async function runLuaScript(path: string): Promise<PluginRunOutput> {
  return invoke<PluginRunOutput>('run_lua_script', { path });
}

export async function getFunctionCfg(addr: number): Promise<CfgLayout | null> {
  return invoke<CfgLayout | null>('get_function_cfg', { addr });
}

export async function decompileFunction(addr: number): Promise<DecompiledFunction | null> {
  return invoke<DecompiledFunction | null>('decompile_function', { addr });
}

export async function searchBytesPattern(
  pattern: string,
  limit = 200,
): Promise<PatternMatch[]> {
  return invoke<PatternMatch[]>('search_bytes_pattern', { pattern, limit });
}

/**
 * Fetches a virtualized disassembly slice over Tauri raw binary IPC and decodes it via DataView.
 */
export async function readDisasmSlice(
  startLine: number,
  count: number,
): Promise<DisasmViewportFrame> {
  const buf = await invoke<ArrayBuffer>('read_disasm_slice', {
    startLine,
    count,
  });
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
 * Fetches raw memory bytes over Tauri binary IPC for the virtualized hex viewer.
 */
export async function readHexSlice(va: number, len: number): Promise<HexViewportFrame> {
  const buf = await invoke<ArrayBuffer>('read_hex_slice', { va, len });
  const view = new DataView(buf);
  const actualVa = Number(view.getBigUint64(0, true));
  const byteLen = view.getUint32(8, true);
  return {
    va: actualVa,
    bytes: new Uint8Array(buf, 16, byteLen),
  };
}
