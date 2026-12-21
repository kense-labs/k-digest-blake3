namespace digest_blake3;

import std;

let IV: u32[8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
struct State { cv: u32[8] = IV, blk: u32[16] = [0; 16], used: i64 = 0, blks: i64 = 0, chunks: u64 = 0, stack: u32[8][54] = [[0; 8]; 54], top: i64 = 0 }

inline fn load_u32_le(b: const u8[:], o: i64) -> u32 {
    return (b[o] as u32) | ((b[o + 1] as u32) << 8) | ((b[o + 2] as u32) << 16) | ((b[o + 3] as u32) << 24);
}

inline fn compress_words(
    cv:      const u32[8]&,
    m0:      u32, m1: u32, m2: u32, m3: u32, m4: u32, m5: u32, m6: u32, m7: u32,
    m8:      u32, m9: u32, m10: u32, m11: u32, m12: u32, m13: u32, m14: u32, m15: u32,
    counter: u64, size: u32, flags: u32,
) -> u32[8] {
    var v0:  u32 = cv[0]; var v1: u32 = cv[1]; var v2: u32 = cv[2]; var v3: u32 = cv[3];
    var v4:  u32 = cv[4]; var v5: u32 = cv[5]; var v6: u32 = cv[6]; var v7: u32 = cv[7];
    var v8:  u32 = 0x6a09e667; var v9: u32 = 0xbb67ae85; var v10: u32 = 0x3c6ef372; var v11: u32 = 0xa54ff53a;
    var v12: u32 = counter as! u32; var v13: u32 = (counter >> 32) as u32; var v14: u32 = size; var v15: u32 = flags;
    v0 += v4 + m0; v12 = rotr(v12 ^ v0, 16); v8 += v12; v4 = rotr(v4 ^ v8, 12);
    v0 += v4 + m1; v12 = rotr(v12 ^ v0, 8); v8 += v12; v4 = rotr(v4 ^ v8, 7);
    v1 += v5 + m2; v13 = rotr(v13 ^ v1, 16); v9 += v13; v5 = rotr(v5 ^ v9, 12);
    v1 += v5 + m3; v13 = rotr(v13 ^ v1, 8); v9 += v13; v5 = rotr(v5 ^ v9, 7);
    v2 += v6 + m4; v14 = rotr(v14 ^ v2, 16); v10 += v14; v6 = rotr(v6 ^ v10, 12);
    v2 += v6 + m5; v14 = rotr(v14 ^ v2, 8); v10 += v14; v6 = rotr(v6 ^ v10, 7);
    v3 += v7 + m6; v15 = rotr(v15 ^ v3, 16); v11 += v15; v7 = rotr(v7 ^ v11, 12);
    v3 += v7 + m7; v15 = rotr(v15 ^ v3, 8); v11 += v15; v7 = rotr(v7 ^ v11, 7);
    v0 += v5 + m8; v15 = rotr(v15 ^ v0, 16); v10 += v15; v5 = rotr(v5 ^ v10, 12);
    v0 += v5 + m9; v15 = rotr(v15 ^ v0, 8); v10 += v15; v5 = rotr(v5 ^ v10, 7);
    v1 += v6 + m10; v12 = rotr(v12 ^ v1, 16); v11 += v12; v6 = rotr(v6 ^ v11, 12);
    v1 += v6 + m11; v12 = rotr(v12 ^ v1, 8); v11 += v12; v6 = rotr(v6 ^ v11, 7);
    v2 += v7 + m12; v13 = rotr(v13 ^ v2, 16); v8 += v13; v7 = rotr(v7 ^ v8, 12);
    v2 += v7 + m13; v13 = rotr(v13 ^ v2, 8); v8 += v13; v7 = rotr(v7 ^ v8, 7);
    v3 += v4 + m14; v14 = rotr(v14 ^ v3, 16); v9 += v14; v4 = rotr(v4 ^ v9, 12);
    v3 += v4 + m15; v14 = rotr(v14 ^ v3, 8); v9 += v14; v4 = rotr(v4 ^ v9, 7);
    v0 += v4 + m2; v12 = rotr(v12 ^ v0, 16); v8 += v12; v4 = rotr(v4 ^ v8, 12);
    v0 += v4 + m6; v12 = rotr(v12 ^ v0, 8); v8 += v12; v4 = rotr(v4 ^ v8, 7);
    v1 += v5 + m3; v13 = rotr(v13 ^ v1, 16); v9 += v13; v5 = rotr(v5 ^ v9, 12);
    v1 += v5 + m10; v13 = rotr(v13 ^ v1, 8); v9 += v13; v5 = rotr(v5 ^ v9, 7);
    v2 += v6 + m7; v14 = rotr(v14 ^ v2, 16); v10 += v14; v6 = rotr(v6 ^ v10, 12);
    v2 += v6 + m0; v14 = rotr(v14 ^ v2, 8); v10 += v14; v6 = rotr(v6 ^ v10, 7);
    v3 += v7 + m4; v15 = rotr(v15 ^ v3, 16); v11 += v15; v7 = rotr(v7 ^ v11, 12);
    v3 += v7 + m13; v15 = rotr(v15 ^ v3, 8); v11 += v15; v7 = rotr(v7 ^ v11, 7);
    v0 += v5 + m1; v15 = rotr(v15 ^ v0, 16); v10 += v15; v5 = rotr(v5 ^ v10, 12);
    v0 += v5 + m11; v15 = rotr(v15 ^ v0, 8); v10 += v15; v5 = rotr(v5 ^ v10, 7);
    v1 += v6 + m12; v12 = rotr(v12 ^ v1, 16); v11 += v12; v6 = rotr(v6 ^ v11, 12);
    v1 += v6 + m5; v12 = rotr(v12 ^ v1, 8); v11 += v12; v6 = rotr(v6 ^ v11, 7);
    v2 += v7 + m9; v13 = rotr(v13 ^ v2, 16); v8 += v13; v7 = rotr(v7 ^ v8, 12);
    v2 += v7 + m14; v13 = rotr(v13 ^ v2, 8); v8 += v13; v7 = rotr(v7 ^ v8, 7);
    v3 += v4 + m15; v14 = rotr(v14 ^ v3, 16); v9 += v14; v4 = rotr(v4 ^ v9, 12);
    v3 += v4 + m8; v14 = rotr(v14 ^ v3, 8); v9 += v14; v4 = rotr(v4 ^ v9, 7);
    v0 += v4 + m3; v12 = rotr(v12 ^ v0, 16); v8 += v12; v4 = rotr(v4 ^ v8, 12);
    v0 += v4 + m4; v12 = rotr(v12 ^ v0, 8); v8 += v12; v4 = rotr(v4 ^ v8, 7);
    v1 += v5 + m10; v13 = rotr(v13 ^ v1, 16); v9 += v13; v5 = rotr(v5 ^ v9, 12);
    v1 += v5 + m12; v13 = rotr(v13 ^ v1, 8); v9 += v13; v5 = rotr(v5 ^ v9, 7);
    v2 += v6 + m13; v14 = rotr(v14 ^ v2, 16); v10 += v14; v6 = rotr(v6 ^ v10, 12);
    v2 += v6 + m2; v14 = rotr(v14 ^ v2, 8); v10 += v14; v6 = rotr(v6 ^ v10, 7);
    v3 += v7 + m7; v15 = rotr(v15 ^ v3, 16); v11 += v15; v7 = rotr(v7 ^ v11, 12);
    v3 += v7 + m14; v15 = rotr(v15 ^ v3, 8); v11 += v15; v7 = rotr(v7 ^ v11, 7);
    v0 += v5 + m6; v15 = rotr(v15 ^ v0, 16); v10 += v15; v5 = rotr(v5 ^ v10, 12);
    v0 += v5 + m5; v15 = rotr(v15 ^ v0, 8); v10 += v15; v5 = rotr(v5 ^ v10, 7);
    v1 += v6 + m9; v12 = rotr(v12 ^ v1, 16); v11 += v12; v6 = rotr(v6 ^ v11, 12);
    v1 += v6 + m0; v12 = rotr(v12 ^ v1, 8); v11 += v12; v6 = rotr(v6 ^ v11, 7);
    v2 += v7 + m11; v13 = rotr(v13 ^ v2, 16); v8 += v13; v7 = rotr(v7 ^ v8, 12);
    v2 += v7 + m15; v13 = rotr(v13 ^ v2, 8); v8 += v13; v7 = rotr(v7 ^ v8, 7);
    v3 += v4 + m8; v14 = rotr(v14 ^ v3, 16); v9 += v14; v4 = rotr(v4 ^ v9, 12);
    v3 += v4 + m1; v14 = rotr(v14 ^ v3, 8); v9 += v14; v4 = rotr(v4 ^ v9, 7);
    v0 += v4 + m10; v12 = rotr(v12 ^ v0, 16); v8 += v12; v4 = rotr(v4 ^ v8, 12);
    v0 += v4 + m7; v12 = rotr(v12 ^ v0, 8); v8 += v12; v4 = rotr(v4 ^ v8, 7);
    v1 += v5 + m12; v13 = rotr(v13 ^ v1, 16); v9 += v13; v5 = rotr(v5 ^ v9, 12);
    v1 += v5 + m9; v13 = rotr(v13 ^ v1, 8); v9 += v13; v5 = rotr(v5 ^ v9, 7);
    v2 += v6 + m14; v14 = rotr(v14 ^ v2, 16); v10 += v14; v6 = rotr(v6 ^ v10, 12);
    v2 += v6 + m3; v14 = rotr(v14 ^ v2, 8); v10 += v14; v6 = rotr(v6 ^ v10, 7);
    v3 += v7 + m13; v15 = rotr(v15 ^ v3, 16); v11 += v15; v7 = rotr(v7 ^ v11, 12);
    v3 += v7 + m15; v15 = rotr(v15 ^ v3, 8); v11 += v15; v7 = rotr(v7 ^ v11, 7);
    v0 += v5 + m4; v15 = rotr(v15 ^ v0, 16); v10 += v15; v5 = rotr(v5 ^ v10, 12);
    v0 += v5 + m0; v15 = rotr(v15 ^ v0, 8); v10 += v15; v5 = rotr(v5 ^ v10, 7);
    v1 += v6 + m11; v12 = rotr(v12 ^ v1, 16); v11 += v12; v6 = rotr(v6 ^ v11, 12);
    v1 += v6 + m2; v12 = rotr(v12 ^ v1, 8); v11 += v12; v6 = rotr(v6 ^ v11, 7);
    v2 += v7 + m5; v13 = rotr(v13 ^ v2, 16); v8 += v13; v7 = rotr(v7 ^ v8, 12);
    v2 += v7 + m8; v13 = rotr(v13 ^ v2, 8); v8 += v13; v7 = rotr(v7 ^ v8, 7);
    v3 += v4 + m1; v14 = rotr(v14 ^ v3, 16); v9 += v14; v4 = rotr(v4 ^ v9, 12);
    v3 += v4 + m6; v14 = rotr(v14 ^ v3, 8); v9 += v14; v4 = rotr(v4 ^ v9, 7);
    v0 += v4 + m12; v12 = rotr(v12 ^ v0, 16); v8 += v12; v4 = rotr(v4 ^ v8, 12);
    v0 += v4 + m13; v12 = rotr(v12 ^ v0, 8); v8 += v12; v4 = rotr(v4 ^ v8, 7);
    v1 += v5 + m9; v13 = rotr(v13 ^ v1, 16); v9 += v13; v5 = rotr(v5 ^ v9, 12);
    v1 += v5 + m11; v13 = rotr(v13 ^ v1, 8); v9 += v13; v5 = rotr(v5 ^ v9, 7);
    v2 += v6 + m15; v14 = rotr(v14 ^ v2, 16); v10 += v14; v6 = rotr(v6 ^ v10, 12);
    v2 += v6 + m10; v14 = rotr(v14 ^ v2, 8); v10 += v14; v6 = rotr(v6 ^ v10, 7);
    v3 += v7 + m14; v15 = rotr(v15 ^ v3, 16); v11 += v15; v7 = rotr(v7 ^ v11, 12);
    v3 += v7 + m8; v15 = rotr(v15 ^ v3, 8); v11 += v15; v7 = rotr(v7 ^ v11, 7);
    v0 += v5 + m7; v15 = rotr(v15 ^ v0, 16); v10 += v15; v5 = rotr(v5 ^ v10, 12);
    v0 += v5 + m2; v15 = rotr(v15 ^ v0, 8); v10 += v15; v5 = rotr(v5 ^ v10, 7);
    v1 += v6 + m5; v12 = rotr(v12 ^ v1, 16); v11 += v12; v6 = rotr(v6 ^ v11, 12);
    v1 += v6 + m3; v12 = rotr(v12 ^ v1, 8); v11 += v12; v6 = rotr(v6 ^ v11, 7);
    v2 += v7 + m0; v13 = rotr(v13 ^ v2, 16); v8 += v13; v7 = rotr(v7 ^ v8, 12);
    v2 += v7 + m1; v13 = rotr(v13 ^ v2, 8); v8 += v13; v7 = rotr(v7 ^ v8, 7);
    v3 += v4 + m6; v14 = rotr(v14 ^ v3, 16); v9 += v14; v4 = rotr(v4 ^ v9, 12);
    v3 += v4 + m4; v14 = rotr(v14 ^ v3, 8); v9 += v14; v4 = rotr(v4 ^ v9, 7);
    v0 += v4 + m9; v12 = rotr(v12 ^ v0, 16); v8 += v12; v4 = rotr(v4 ^ v8, 12);
    v0 += v4 + m14; v12 = rotr(v12 ^ v0, 8); v8 += v12; v4 = rotr(v4 ^ v8, 7);
    v1 += v5 + m11; v13 = rotr(v13 ^ v1, 16); v9 += v13; v5 = rotr(v5 ^ v9, 12);
    v1 += v5 + m5; v13 = rotr(v13 ^ v1, 8); v9 += v13; v5 = rotr(v5 ^ v9, 7);
    v2 += v6 + m8; v14 = rotr(v14 ^ v2, 16); v10 += v14; v6 = rotr(v6 ^ v10, 12);
    v2 += v6 + m12; v14 = rotr(v14 ^ v2, 8); v10 += v14; v6 = rotr(v6 ^ v10, 7);
    v3 += v7 + m15; v15 = rotr(v15 ^ v3, 16); v11 += v15; v7 = rotr(v7 ^ v11, 12);
    v3 += v7 + m1; v15 = rotr(v15 ^ v3, 8); v11 += v15; v7 = rotr(v7 ^ v11, 7);
    v0 += v5 + m13; v15 = rotr(v15 ^ v0, 16); v10 += v15; v5 = rotr(v5 ^ v10, 12);
    v0 += v5 + m3; v15 = rotr(v15 ^ v0, 8); v10 += v15; v5 = rotr(v5 ^ v10, 7);
    v1 += v6 + m0; v12 = rotr(v12 ^ v1, 16); v11 += v12; v6 = rotr(v6 ^ v11, 12);
    v1 += v6 + m10; v12 = rotr(v12 ^ v1, 8); v11 += v12; v6 = rotr(v6 ^ v11, 7);
    v2 += v7 + m2; v13 = rotr(v13 ^ v2, 16); v8 += v13; v7 = rotr(v7 ^ v8, 12);
    v2 += v7 + m6; v13 = rotr(v13 ^ v2, 8); v8 += v13; v7 = rotr(v7 ^ v8, 7);
    v3 += v4 + m4; v14 = rotr(v14 ^ v3, 16); v9 += v14; v4 = rotr(v4 ^ v9, 12);
    v3 += v4 + m7; v14 = rotr(v14 ^ v3, 8); v9 += v14; v4 = rotr(v4 ^ v9, 7);
    v0 += v4 + m11; v12 = rotr(v12 ^ v0, 16); v8 += v12; v4 = rotr(v4 ^ v8, 12);
    v0 += v4 + m15; v12 = rotr(v12 ^ v0, 8); v8 += v12; v4 = rotr(v4 ^ v8, 7);
    v1 += v5 + m5; v13 = rotr(v13 ^ v1, 16); v9 += v13; v5 = rotr(v5 ^ v9, 12);
    v1 += v5 + m0; v13 = rotr(v13 ^ v1, 8); v9 += v13; v5 = rotr(v5 ^ v9, 7);
    v2 += v6 + m1; v14 = rotr(v14 ^ v2, 16); v10 += v14; v6 = rotr(v6 ^ v10, 12);
    v2 += v6 + m9; v14 = rotr(v14 ^ v2, 8); v10 += v14; v6 = rotr(v6 ^ v10, 7);
    v3 += v7 + m8; v15 = rotr(v15 ^ v3, 16); v11 += v15; v7 = rotr(v7 ^ v11, 12);
    v3 += v7 + m6; v15 = rotr(v15 ^ v3, 8); v11 += v15; v7 = rotr(v7 ^ v11, 7);
    v0 += v5 + m14; v15 = rotr(v15 ^ v0, 16); v10 += v15; v5 = rotr(v5 ^ v10, 12);
    v0 += v5 + m10; v15 = rotr(v15 ^ v0, 8); v10 += v15; v5 = rotr(v5 ^ v10, 7);
    v1 += v6 + m2; v12 = rotr(v12 ^ v1, 16); v11 += v12; v6 = rotr(v6 ^ v11, 12);
    v1 += v6 + m12; v12 = rotr(v12 ^ v1, 8); v11 += v12; v6 = rotr(v6 ^ v11, 7);
    v2 += v7 + m3; v13 = rotr(v13 ^ v2, 16); v8 += v13; v7 = rotr(v7 ^ v8, 12);
    v2 += v7 + m4; v13 = rotr(v13 ^ v2, 8); v8 += v13; v7 = rotr(v7 ^ v8, 7);
    v3 += v4 + m7; v14 = rotr(v14 ^ v3, 16); v9 += v14; v4 = rotr(v4 ^ v9, 12);
    v3 += v4 + m13; v14 = rotr(v14 ^ v3, 8); v9 += v14; v4 = rotr(v4 ^ v9, 7);
    return [v0 ^ v8, v1 ^ v9, v2 ^ v10, v3 ^ v11, v4 ^ v12, v5 ^ v13, v6 ^ v14, v7 ^ v15];
}

inline fn mix(v: u32[16]&, a: i64, b: i64, c: i64, d: i64, x: u32, y: u32) {
    v[a] += v[b] + x; v[d] = rotr(v[d] ^ v[a], 16); v[c] += v[d]; v[b] = rotr(v[b] ^ v[c], 12);
    v[a] += v[b] + y; v[d] = rotr(v[d] ^ v[a], 8); v[c] += v[d]; v[b] = rotr(v[b] ^ v[c], 7);
}

fn compress_tail(cv: const u32[8]&, blk: const u32[16]&, counter: u64, size: i64, flags: u32) -> u32[8] {
    var v: u32[16] = [cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
                      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                      counter as! u32, (counter >> 32) as u32, size as u32, flags];
    var m: u32[16] = blk;
    let perm: i64[16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
    for r in 7 {
        mix(v, 0, 4, 8, 12, m[0], m[1]); mix(v, 1, 5, 9, 13, m[2], m[3]);
        mix(v, 2, 6, 10, 14, m[4], m[5]); mix(v, 3, 7, 11, 15, m[6], m[7]);
        mix(v, 0, 5, 10, 15, m[8], m[9]); mix(v, 1, 6, 11, 12, m[10], m[11]);
        mix(v, 2, 7, 8, 13, m[12], m[13]); mix(v, 3, 4, 9, 14, m[14], m[15]);
        let prior = m; for j in 16 { m[j] = prior[perm[j] & 15]; }
    }
    return [v[0] ^ v[8], v[1] ^ v[9], v[2] ^ v[10], v[3] ^ v[11], v[4] ^ v[12], v[5] ^ v[13], v[6] ^ v[14], v[7] ^ v[15]];
}

inline fn parent(a: const u32[8]&, b: const u32[8]&, root: bool) -> u32[8] {
    return compress_words(IV, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7],
                          b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                          0, 64, if root { 12 } else { 4 });
}

inline fn advance_words(h: State&, m0: u32, m1: u32, m2: u32, m3: u32, m4: u32, m5: u32, m6: u32, m7: u32,
                        m8: u32, m9: u32, m10: u32, m11: u32, m12: u32, m13: u32, m14: u32, m15: u32) {
    let flags: u32 = if h.blks == 0 { 1 } else if h.blks == 15 { 2 } else { 0 };
    h.cv = compress_words(h.cv, m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15, h.chunks, 64, flags);
    h.blks += 1;
    if h.blks == 16 {
        h.chunks += 1; var count = h.chunks;
        while (count & 1) == 0 {
            h.top -= 1;
            let t = h.top; if t >= 0 && t < 54 { h.cv = parent(h.stack[t], h.cv, false); }
            count >>= 1;
        }
        let t = h.top; if t >= 0 && t < 54 { h.stack[t] = h.cv; } h.top += 1; h.cv = IV; h.blks = 0;
    }
}

inline fn advance(h: State&) {
    advance_words(h, h.blk[0], h.blk[1], h.blk[2], h.blk[3], h.blk[4], h.blk[5], h.blk[6], h.blk[7],
                  h.blk[8], h.blk[9], h.blk[10], h.blk[11], h.blk[12], h.blk[13], h.blk[14], h.blk[15]);
    h.used = 0; for i in 16 { h.blk[i] = 0; }
}

fn update_hash(h: State&, s: const u8[:]) {
    var pos: i64 = 0;
    let n = s.len;
    if h.used > 0 && n > 0 {
        if h.used == 64 { advance(h); }
        else {
            let need = 64 - h.used;
            let take = if n < need { n } else { need };
            if take > 0 && take <= n { let src = s[0..take];
                for i in take {
                    let u = h.used;
                    h.blk[(u >> 2) & 15] |= (src[i] as u32) << ((u & 3) << 3);
                    h.used = u + 1;
                } }
            pos = take;
            if h.used == 64 && pos < n { advance(h); }
        }
    }
    while pos >= 0 && pos + 64 < n {
        let b = s[pos..pos + 64];
        advance_words(h,
            load_u32_le(b, 0), load_u32_le(b, 4), load_u32_le(b, 8), load_u32_le(b, 12),
            load_u32_le(b, 16), load_u32_le(b, 20), load_u32_le(b, 24), load_u32_le(b, 28),
            load_u32_le(b, 32), load_u32_le(b, 36), load_u32_le(b, 40), load_u32_le(b, 44),
            load_u32_le(b, 48), load_u32_le(b, 52), load_u32_le(b, 56), load_u32_le(b, 60));
        pos += 64;
    }
    if pos >= 0 && pos + 64 == n {
        let b = s[pos..pos + 64];
        for i in 16 { h.blk[i] = load_u32_le(b, i * 4); }
        h.used = 64;
        return;
    }
    if pos >= 0 && pos < n {
        let rem = s[pos..n];
        for c in rem {
            let u = h.used;
            h.blk[(u >> 2) & 15] |= (c as u32) << ((u & 3) << 3);
            h.used = u + 1;
        }
    }
}

fn finish(h: State&) -> u8[32] {
    var flags: u32 = 2; if h.blks == 0 { flags |= 1; } if h.top == 0 { flags |= 8; }
    var cv: u32[8] = if h.used == 64 {
        compress_words(h.cv, h.blk[0], h.blk[1], h.blk[2], h.blk[3], h.blk[4], h.blk[5], h.blk[6], h.blk[7],
                       h.blk[8], h.blk[9], h.blk[10], h.blk[11], h.blk[12], h.blk[13], h.blk[14], h.blk[15],
                       h.chunks, 64, flags)
    } else {
        compress_tail(h.cv, h.blk, h.chunks, h.used, flags)
    };
    var i = h.top;
    while i > 0 {
        i -= 1;
        if i >= 0 && i < 54 { cv = parent(h.stack[i], cv, i == 0); }
    }
    var out: u8[32] = [0; 32];
    for j in 8 {
        let w = cv[j];
        out[j * 4] = (w & 255) as! u8;
        out[j * 4 + 1] = ((w >> 8) & 255) as! u8;
        out[j * 4 + 2] = ((w >> 16) & 255) as! u8;
        out[j * 4 + 3] = (w >> 24) as! u8;
    }
    return out;
}

inline fn hash_tree(s: const u8[:]) -> u8[32] { var h = State { .. }; update_hash(h, s); return finish(h); }
