import std;
import digest_blake3 from "..";

fn main() {
    let a = digest_blake3::hash_tree(""); let b = digest_blake3::hash_tree("abc");
    let empty: u8[32] = [175, 19, 73, 185, 245, 249, 161, 166, 160, 64, 77, 234, 54, 220, 201, 73, 155, 203, 37, 201, 173, 193, 18, 183, 204, 154, 147, 202, 228, 31, 50, 98]; let abc: u8[32] = [100, 55, 179, 172, 56, 70, 81, 51, 255, 182, 59, 117, 39, 58, 141, 181, 72, 197, 88, 70, 93, 121, 219, 3, 253, 53, 156, 108, 213, 189, 157, 133];
    assert(a[..] == empty[..] && b[..] == abc[..]);
    var h = digest_blake3::State { .. }; digest_blake3::update_hash(h, "a"); digest_blake3::update_hash(h, "bc");
    let c = digest_blake3::finish(h); assert(c[..] == abc[..]);
    print("E2E OK");
}
