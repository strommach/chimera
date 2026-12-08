use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

use crate::analysis::{EdgeKind, Function};
use crate::disasm::FlowKind;
use crate::project::Project;
use crate::types::Addr;

/// Visual geometry parameters for CFG layout computation.
#[derive(Debug, Clone, Copy)]
pub struct LayoutConfig {
    pub char_width: f32,
    pub line_height: f32,
    pub header_height: f32,
    pub padding_x: f32,
    pub padding_y: f32,
    pub min_node_width: f32,
    pub max_node_width: f32,
    pub node_gap_x: f32,
    pub layer_gap_y: f32,
    pub canvas_margin: f32,
}

impl Default for LayoutConfig {
    fn default() -> Self {
        Self {
            char_width: 7.4,
            line_height: 18.0,
            header_height: 24.0,
            padding_x: 12.0,
            padding_y: 8.0,
            min_node_width: 240.0,
            max_node_width: 560.0,
            node_gap_x: 42.0,
            layer_gap_y: 54.0,
            canvas_margin: 48.0,
        }
    }
}

/// Pre-formatted instruction line inside a laid-out CFG basic block node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CfgInsnLine {
    pub addr: Addr,
    pub mnemonic: String,
    pub operands: String,
    pub flow_kind: u8,
    pub target_addr: Addr,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

/// A positioned basic block box in world coordinates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CfgLayoutNode {
    pub block_start: Addr,
    pub block_end: Addr,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub layer: usize,
    pub is_entry: bool,
    pub lines: Vec<CfgInsnLine>,
}

/// A routed orthogonal edge polyline connecting two basic blocks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CfgLayoutEdge {
    pub from: Addr,
    pub to: Addr,
    pub kind: EdgeKind,
    pub is_back_edge: bool,
    pub points: Vec<(f32, f32)>,
}

/// Complete laid-out Control Flow Graph for a single function.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CfgLayout {
    pub func_entry: Addr,
    pub func_name: String,
    pub func_color: Option<String>,
    pub width: f32,
    pub height: f32,
    pub nodes: Vec<CfgLayoutNode>,
    pub edges: Vec<CfgLayoutEdge>,
}

/// Computes a deterministic Sugiyama-style hierarchical layout and orthogonal edge routes
/// for `func`.
pub fn layout_function_cfg(
    project: &Project,
    func: &Function,
    cfg: &LayoutConfig,
) -> CfgLayout {
    let n = func.blocks.len();
    if n == 0 {
        return CfgLayout {
            func_entry: func.entry,
            func_name: func.name.clone(),
            func_color: project.color_at(func.entry).map(str::to_string),
            width: cfg.canvas_margin * 2.0,
            height: cfg.canvas_margin * 2.0,
            nodes: Vec::new(),
            edges: Vec::new(),
        };
    }

    let addr_to_idx: FxHashMap<Addr, usize> = func
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start, i))
        .collect();

    // Build adjacency list indexed by block position.
    let mut adj: Vec<Vec<(usize, EdgeKind)>> = vec![Vec::new(); n];
    for edge in &func.edges {
        if let (Some(&u), Some(&v)) = (addr_to_idx.get(&edge.from), addr_to_idx.get(&edge.to)) {
            adj[u].push((v, edge.kind));
        }
    }

    // Stage 1: Identify cycle-creating back-edges via DFS from entry block.
    let entry_idx = addr_to_idx.get(&func.entry).copied().unwrap_or(0);
    let back_edges = find_back_edges(n, entry_idx, &adj);

    // Build DAG predecessor/successor lists (excluding back-edges).
    let mut dag_succ: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut dag_pred: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (u, outs) in adj.iter().enumerate() {
        for &(v, _) in outs {
            if !back_edges.contains(&(u, v)) && u != v {
                dag_succ[u].push(v);
                dag_pred[v].push(u);
            }
        }
    }

    // Stage 2: Longest-path layering on the DAG (Kahn topological order).
    let layers_of = assign_layers(n, &dag_succ, &dag_pred);
    let max_layer = layers_of.iter().copied().max().unwrap_or(0);
    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); max_layer + 1];
    for (idx, &l) in layers_of.iter().enumerate() {
        layers[l].push(idx);
    }

    // Stage 3: Barycenter crossing reduction (top-down + bottom-up sweeps).
    reduce_crossings(&mut layers, &dag_pred, &dag_succ, &adj);

    // Stage 4: Pre-format instruction lines and measure each node's bounding box.
    let analysis = project.analysis.as_ref();
    let mut raw_nodes: Vec<(Vec<CfgInsnLine>, f32, f32)> = Vec::with_capacity(n);
    for block in &func.blocks {
        let mut lines = Vec::with_capacity(block.instructions.len());
        let mut max_chars = format!("loc_{:x}:", block.start).len() + 4;

        for insn in &block.instructions {
            let target_addr = match insn.flow {
                FlowKind::Call(t)
                | FlowKind::UnconditionalBranch(t)
                | FlowKind::ConditionalBranch(t) => t,
                _ => analysis
                    .and_then(|a| a.xrefs_from(insn.addr).first().map(|x| x.to_addr))
                    .unwrap_or(0),
            };

            let mut notes = Vec::new();
            if let Some(c) = project.comment_at(insn.addr) {
                if insn.addr != func.entry {
                    notes.push(c.to_string());
                }
            }
            if let Some(a) = analysis {
                if let Some(xref_note) = a.xrefs_from(insn.addr).into_iter().find_map(|x| {
                    if let Some(s) = a.string_at(x.to_addr) {
                        Some(format!("\"{}\"", preview_str(&s.value, 36)))
                    } else {
                        project.display_name(x.to_addr)
                    }
                }) {
                    notes.push(xref_note);
                }
            }
            let comment = notes.join(" | ");
            // Estimate character width: "0x00001000  mnem     operands ; comment"
            let char_len = 12
                + insn.mnemonic.len().max(7)
                + 2
                + insn.operands.len()
                + if comment.is_empty() {
                    0
                } else {
                    3 + comment.len().min(40)
                };
            max_chars = max_chars.max(char_len);

            lines.push(CfgInsnLine {
                addr: insn.addr,
                mnemonic: insn.mnemonic.clone(),
                operands: insn.operands.clone(),
                flow_kind: flow_to_u8(insn.flow),
                target_addr,
                comment,
            });
        }

        let width = (max_chars as f32 * cfg.char_width + cfg.padding_x * 2.0)
            .clamp(cfg.min_node_width, cfg.max_node_width);
        let height =
            cfg.header_height + cfg.padding_y * 2.0 + (lines.len().max(1) as f32) * cfg.line_height;
        raw_nodes.push((lines, width, height));
    }

    // Stage 5: Compute (x, y) positions centered horizontally per layer.
    let mut layer_widths = vec![0.0f32; layers.len()];
    let mut layer_heights = vec![0.0f32; layers.len()];
    for (l_idx, layer) in layers.iter().enumerate() {
        let mut total_w = 0.0f32;
        let mut max_h = 0.0f32;
        for (pos, &node_idx) in layer.iter().enumerate() {
            let (_, w, h) = &raw_nodes[node_idx];
            if pos > 0 {
                total_w += cfg.node_gap_x;
            }
            total_w += *w;
            max_h = max_h.max(*h);
        }
        layer_widths[l_idx] = total_w;
        layer_heights[l_idx] = max_h;
    }

    let max_layer_w = layer_widths.iter().copied().fold(0.0f32, f32::max);
    let mut node_rects: Vec<(f32, f32, f32, f32)> = vec![(0.0, 0.0, 0.0, 0.0); n];
    let mut layer_bottom_y = vec![0.0f32; layers.len()];
    let mut cur_y = cfg.canvas_margin;

    for (l_idx, layer) in layers.iter().enumerate() {
        let mut cur_x = cfg.canvas_margin + (max_layer_w - layer_widths[l_idx]) * 0.5;
        for &node_idx in layer {
            let (_, w, h) = &raw_nodes[node_idx];
            node_rects[node_idx] = (cur_x, cur_y, *w, *h);
            cur_x += *w + cfg.node_gap_x;
        }
        layer_bottom_y[l_idx] = cur_y + layer_heights[l_idx];
        cur_y += layer_heights[l_idx] + cfg.layer_gap_y;
    }

    let mut total_width = max_layer_w + cfg.canvas_margin * 2.0;
    let total_height = (cur_y - cfg.layer_gap_y + cfg.canvas_margin).max(cfg.canvas_margin * 2.0);

    // Stage 6: Route orthogonal edge polylines.
    let mut edges_out = Vec::with_capacity(func.edges.len());
    let mut channel_counts: FxHashMap<usize, usize> = FxHashMap::default();
    let mut back_gutter_count = 0usize;

    for edge in &func.edges {
        let (Some(&u), Some(&v)) = (addr_to_idx.get(&edge.from), addr_to_idx.get(&edge.to)) else {
            continue;
        };
        let is_back = back_edges.contains(&(u, v)) || u == v || layers_of[v] <= layers_of[u];
        let (ux, uy, uw, uh) = node_rects[u];
        let (vx, vy, vw, _vh) = node_rects[v];

        // Choose source X port: ConditionalFalse -> left-ish, ConditionalTrue -> right-ish, else center.
        let src_x = match edge.kind {
            EdgeKind::ConditionalFalse => ux + uw * 0.30,
            EdgeKind::ConditionalTrue => ux + uw * 0.70,
            EdgeKind::Unconditional | EdgeKind::Fallthrough | EdgeKind::Switch => ux + uw * 0.50,
        };
        let src_y = uy + uh;
        let dst_x = vx + vw * 0.50;
        let dst_y = vy;

        let points = if is_back {
            back_gutter_count += 1;
            let gutter_x =
                cfg.canvas_margin + max_layer_w + 22.0 + (back_gutter_count as f32) * 16.0;
            total_width = total_width.max(gutter_x + cfg.canvas_margin);
            let exit_y = src_y + 14.0 + ((back_gutter_count % 3) as f32) * 6.0;
            let entry_y = (dst_y - 16.0 - ((back_gutter_count % 3) as f32) * 6.0).max(8.0);
            vec![
                (src_x, src_y),
                (src_x, exit_y),
                (gutter_x, exit_y),
                (gutter_x, entry_y),
                (dst_x, entry_y),
                (dst_x, dst_y),
            ]
        } else {
            let src_layer = layers_of[u];
            let slot = channel_counts.entry(src_layer).or_insert(0);
            let slot_idx = *slot;
            *slot += 1;
            let base_mid = layer_bottom_y[src_layer] + 16.0;
            let max_mid = dst_y - 12.0;
            let mid_y = (base_mid + ((slot_idx % 5) as f32) * 6.0).min(max_mid.max(base_mid));
            if (src_x - dst_x).abs() < 2.0 && layers_of[v] == src_layer + 1 {
                vec![(src_x, src_y), (dst_x, dst_y)]
            } else {
                vec![
                    (src_x, src_y),
                    (src_x, mid_y),
                    (dst_x, mid_y),
                    (dst_x, dst_y),
                ]
            }
        };

        edges_out.push(CfgLayoutEdge {
            from: edge.from,
            to: edge.to,
            kind: edge.kind,
            is_back_edge: is_back,
            points,
        });
    }

    // Assemble final node list.
    let mut nodes_out = Vec::with_capacity(n);
    for (idx, (lines, _, _)) in raw_nodes.into_iter().enumerate() {
        let block = &func.blocks[idx];
        let (x, y, width, height) = node_rects[idx];
        nodes_out.push(CfgLayoutNode {
            block_start: block.start,
            block_end: block.end,
            x,
            y,
            width,
            height,
            layer: layers_of[idx],
            is_entry: idx == entry_idx,
            lines,
        });
    }

    CfgLayout {
        func_entry: func.entry,
        func_name: func.name.clone(),
        func_color: project.color_at(func.entry).map(str::to_string),
        width: total_width,
        height: total_height,
        nodes: nodes_out,
        edges: edges_out,
    }
}

fn find_back_edges(n: usize, entry: usize, adj: &[Vec<(usize, EdgeKind)>]) -> FxHashSet<(usize, usize)> {
    let mut state = vec![0u8; n]; // 0=unvisited, 1=on_stack, 2=done
    let mut back = FxHashSet::default();

    fn dfs(
        u: usize,
        adj: &[Vec<(usize, EdgeKind)>],
        state: &mut [u8],
        back: &mut FxHashSet<(usize, usize)>,
    ) {
        state[u] = 1;
        for &(v, _) in &adj[u] {
            match state[v] {
                1 => {
                    back.insert((u, v));
                }
                0 => dfs(v, adj, state, back),
                _ => {}
            }
        }
        state[u] = 2;
    }

    if entry < n {
        dfs(entry, adj, &mut state, &mut back);
    }
    for i in 0..n {
        if state[i] == 0 {
            dfs(i, adj, &mut state, &mut back);
        }
    }
    back
}

fn assign_layers(n: usize, dag_succ: &[Vec<usize>], dag_pred: &[Vec<usize>]) -> Vec<usize> {
    let mut indeg: Vec<usize> = dag_pred.iter().map(Vec::len).collect();
    let mut queue = std::collections::VecDeque::new();
    let mut layer = vec![0usize; n];

    for (i, &d) in indeg.iter().enumerate() {
        if d == 0 {
            queue.push_back(i);
        }
    }

    while let Some(u) = queue.pop_front() {
        let next_layer = layer[u] + 1;
        for &v in &dag_succ[u] {
            if next_layer > layer[v] {
                layer[v] = next_layer;
            }
            indeg[v] = indeg[v].saturating_sub(1);
            if indeg[v] == 0 {
                queue.push_back(v);
            }
        }
    }

    layer
}

fn reduce_crossings(
    layers: &mut [Vec<usize>],
    dag_pred: &[Vec<usize>],
    dag_succ: &[Vec<usize>],
    adj: &[Vec<(usize, EdgeKind)>],
) {
    if layers.len() <= 1 {
        return;
    }

    // Build edge-bias map so ConditionalFalse prefers left (-0.15) and ConditionalTrue prefers right (+0.15).
    let mut edge_bias: FxHashMap<(usize, usize), f32> = FxHashMap::default();
    for (u, outs) in adj.iter().enumerate() {
        for &(v, kind) in outs {
            let bias = match kind {
                EdgeKind::ConditionalFalse => -0.15,
                EdgeKind::ConditionalTrue => 0.15,
                _ => 0.0,
            };
            edge_bias.insert((u, v), bias);
        }
    }

    for _pass in 0..3 {
        // Top-down barycenter sweep.
        for l in 1..layers.len() {
            let prev_pos: FxHashMap<usize, usize> = layers[l - 1]
                .iter()
                .enumerate()
                .map(|(p, &id)| (id, p))
                .collect();
            let mut scored: Vec<(f32, usize)> = layers[l]
                .iter()
                .enumerate()
                .map(|(cur_pos, &node)| {
                    let mut sum = 0.0f32;
                    let mut count = 0usize;
                    for &p in &dag_pred[node] {
                        if let Some(&pos) = prev_pos.get(&p) {
                            sum += pos as f32 + edge_bias.get(&(p, node)).copied().unwrap_or(0.0);
                            count += 1;
                        }
                    }
                    let score = if count > 0 {
                        sum / count as f32
                    } else {
                        cur_pos as f32
                    };
                    (score, node)
                })
                .collect();
            scored.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            layers[l] = scored.into_iter().map(|(_, id)| id).collect();
        }

        // Bottom-up barycenter sweep.
        for l in (0..layers.len() - 1).rev() {
            let next_pos: FxHashMap<usize, usize> = layers[l + 1]
                .iter()
                .enumerate()
                .map(|(p, &id)| (id, p))
                .collect();
            let mut scored: Vec<(f32, usize)> = layers[l]
                .iter()
                .enumerate()
                .map(|(cur_pos, &node)| {
                    let mut sum = 0.0f32;
                    let mut count = 0usize;
                    for &s in &dag_succ[node] {
                        if let Some(&pos) = next_pos.get(&s) {
                            sum += pos as f32;
                            count += 1;
                        }
                    }
                    let score = if count > 0 {
                        sum / count as f32
                    } else {
                        cur_pos as f32
                    };
                    (score, node)
                })
                .collect();
            scored.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            layers[l] = scored.into_iter().map(|(_, id)| id).collect();
        }
    }
}

fn flow_to_u8(flow: FlowKind) -> u8 {
    match flow {
        FlowKind::Next => 0,
        FlowKind::UnconditionalBranch(_) => 1,
        FlowKind::ConditionalBranch(_) => 2,
        FlowKind::Call(_) => 3,
        FlowKind::IndirectBranch => 4,
        FlowKind::IndirectCall => 5,
        FlowKind::Return => 6,
        FlowKind::Trap => 7,
    }
}

fn preview_str(s: &str, max_chars: usize) -> String {
    let clean = s.replace('\n', "\\n").replace('\r', "\\r").replace('\t', "\\t");
    if clean.chars().count() > max_chars {
        let p: String = clean.chars().take(max_chars).collect();
        format!("{p}...")
    } else {
        clean
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::AnalysisOptions;
    use crate::loader::LoadOptions;
    use crate::types::Arch;

    #[test]
    fn diamond_cfg_produces_three_layers_without_overlap() {
        // 0x1000: test edi, edi; je 0x1008; mov eax, 1; jmp 0x100a; xor eax, eax; ret
        let code = vec![
            0x85, 0xff, // 0x1000 test edi, edi
            0x74, 0x07, // 0x1002 je 0x100b
            0xb8, 0x01, 0x00, 0x00, 0x00, // 0x1004 mov eax, 1
            0xeb, 0x02, // 0x1009 jmp 0x100d
            0x31, 0xc0, // 0x100b xor eax, eax
            0xc3, // 0x100d ret
        ];
        let mut proj = Project::from_bytes(
            code,
            &LoadOptions {
                arch_hint: Some(Arch::X86_64),
                base_addr: 0x1000,
                force_raw: true,
            },
        )
        .unwrap();
        proj.analyze(&AnalysisOptions::default()).unwrap();
        let func = proj.analysis.as_ref().unwrap().function_at(0x1000).unwrap();

        let layout = layout_function_cfg(&proj, func, &LayoutConfig::default());
        assert_eq!(layout.nodes.len(), 4);
        assert_eq!(layout.edges.len(), 4);
        assert!(layout.edges.iter().all(|e| !e.is_back_edge));

        // Verify entry is at layer 0 and merge block is at layer 2.
        let entry = layout.nodes.iter().find(|n| n.block_start == 0x1000).unwrap();
        let merge = layout.nodes.iter().find(|n| n.block_start == 0x100d).unwrap();
        assert_eq!(entry.layer, 0);
        assert_eq!(merge.layer, 2);

        // Verify no two nodes overlap.
        for i in 0..layout.nodes.len() {
            for j in i + 1..layout.nodes.len() {
                let a = &layout.nodes[i];
                let b = &layout.nodes[j];
                let overlap_x = a.x < b.x + b.width && a.x + a.width > b.x;
                let overlap_y = a.y < b.y + b.height && a.y + a.height > b.y;
                assert!(!(overlap_x && overlap_y), "nodes {i} and {j} overlap");
            }
        }
    }

    #[test]
    fn loop_cfg_identifies_back_edge() {
        // 0x1000: dec edi (ff cf); jne 0x1000 (75 fc); ret (c3)
        let code = vec![0xff, 0xcf, 0x75, 0xfc, 0xc3];
        let mut proj = Project::from_bytes(
            code,
            &LoadOptions {
                arch_hint: Some(Arch::X86_64),
                base_addr: 0x1000,
                force_raw: true,
            },
        )
        .unwrap();
        proj.analyze(&AnalysisOptions::default()).unwrap();
        let func = proj.analysis.as_ref().unwrap().function_at(0x1000).unwrap();

        let layout = layout_function_cfg(&proj, func, &LayoutConfig::default());
        assert_eq!(layout.nodes.len(), 2);
        assert!(layout.edges.iter().any(|e| e.is_back_edge && e.from == 0x1000 && e.to == 0x1000));
    }
}
