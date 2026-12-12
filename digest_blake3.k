namespace digest_blake3;

import std;

let IV: u32[8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
struct State { cv: u32[8] = IV, blk: u32[16] = [0; 16], used: i64 = 0, blks: i64 = 0, chunks: u64 = 0, stack: u32[8][54] = [[0; 8]; 54], top: i64 = 0 }
fn mix(v: u32[:], a: i64, b: i64, c: i64, d: i64, x: u32, y: u32) {
    v[a] += v[b] + x; v[d] = rotr(v[d] ^ v[a], 16); v[c] += v[d]; v[b] = rotr(v[b] ^ v[c], 12);
    v[a] += v[b] + y; v[d] = rotr(v[d] ^ v[a], 8); v[c] += v[d]; v[b] = rotr(v[b] ^ v[c], 7);
}
fn compress(cv: const u32[:], blk: const u32[:], counter: u64, size: i64, flags: u32) -> u32[8] {
    var v: u32[16] = [0; 16]; var m: u32[16] = [0; 16];
    for i in 8 { v[i] = cv[i]; } for i in 4 { v[i + 8] = IV[i]; } for i in 16 { m[i] = blk[i]; }
    v[12] = counter as! u32; v[13] = (counter >> 32) as u32; v[14] = size as u32; v[15] = flags;
    let perm = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
    for r in 7 {
        for i in 4 { mix(v, i, i + 4, i + 8, i + 12, m[2 * i], m[2 * i + 1]); }
        for i in 4 { mix(v, i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4, m[8 + 2 * i], m[9 + 2 * i]); }
        let prior = m; for j in 16 { m[j] = prior[perm[j]]; }
    }
    var result: u32[8] = [0; 8]; for i in 8 { result[i] = v[i] ^ v[i + 8]; } return result;
}
fn parent(a: const u32[:], b: const u32[:], root: bool) -> u32[8] {
    var m: u32[16] = [0; 16]; for i in 8 { m[i] = a[i]; m[i + 8] = b[i]; }
    return compress(IV, m, 0, 64, if root { 12 } else { 4 });
}
fn advance(h: State&) {
    let flags: u32 = if h.blks == 0 { 1 } else if h.blks == 15 { 2 } else { 0 };
    h.cv = compress(h.cv, h.blk, h.chunks, 64, flags);
    h.used = 0; h.blks += 1; for i in 16 { h.blk[i] = 0; }
    if h.blks == 16 {
        h.chunks += 1; var count = h.chunks;
        while (count & 1) == 0 { h.top -= 1; h.cv = parent(h.stack[h.top], h.cv, false); count >>= 1; }
        h.stack[h.top] = h.cv; h.top += 1; h.cv = IV; h.blks = 0;
    }
}
fn update_hash(h: State&, s: const u8[:]) {
    for c in s { if h.used == 64 { advance(h); }
        h.blk[h.used / 4] |= (c as u32) << (8 * (h.used % 4)); h.used += 1; }
}
fn finish(h: State&) -> u8[32] {
    var flags: u32 = 2; if h.blks == 0 { flags |= 1; } if h.top == 0 { flags |= 8; }
    var cv = compress(h.cv, h.blk, h.chunks, h.used, flags);
    var i = h.top; while i > 0 { i -= 1; cv = parent(h.stack[i], cv, i == 0); }
    var out: u8[32] = [0; 32]; for j in 32 { out[j] = (cv[j / 4] >> (8 * (j % 4))) as! u8; } return out;
}
fn hash_tree(s: const u8[:]) -> u8[32] { var h = State { .. }; update_hash(h, s); return finish(h); }
