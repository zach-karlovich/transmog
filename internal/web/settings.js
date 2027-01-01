// transmog Settings: the running config as a form. Anyone can read it;
// saving needs the router admin password. Loaded only when opened.
"use strict";

(function (root) {
  // ---- crypt(3) for the sign-in challenge ------------------------------------
  //
  // The page is plain http, where browsers withhold WebCrypto, so the
  // hashes are here: MD5, SHA-256 and SHA-512, the three crypt formats
  // routers use ($1$, $5$, $6$), and HMAC-SHA256. The password is hashed
  // with root's salt and only an HMAC of a one-time nonce is sent.

  const utf8 = (s) => new TextEncoder().encode(s);
  const concat = (...parts) => {
    const n = parts.reduce((a, p) => a + p.length, 0);
    const out = new Uint8Array(n);
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  };
  const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

  function md5(msg) {
    const K = new Int32Array(64), S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
    for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0;
    const len = msg.length, padded = new Uint8Array(((len + 8) >> 6) * 64 + 64);
    padded.set(msg);
    padded[len] = 0x80;
    const bits = len * 8;
    const dv = new DataView(padded.buffer);
    dv.setUint32(padded.length - 8, bits >>> 0, true);
    dv.setUint32(padded.length - 4, Math.floor(bits / 4294967296), true);
    let a0 = 0x67452301, b0 = 0xefcdab89 | 0, c0 = 0x98badcfe | 0, d0 = 0x10325476;
    const M = new Int32Array(16);
    for (let off = 0; off < padded.length; off += 64) {
      for (let i = 0; i < 16; i++) M[i] = dv.getInt32(off + i * 4, true);
      let a = a0, b = b0, c = c0, d = d0;
      for (let i = 0; i < 64; i++) {
        let f, g;
        if (i < 16) { f = (b & c) | (~b & d); g = i; }
        else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) & 15; }
        else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) & 15; }
        else { f = c ^ (b | ~d); g = (7 * i) & 15; }
        const s = S[(i >> 4) * 4 + (i & 3)];
        const t = (a + f + K[i] + M[g]) | 0;
        a = d; d = c; c = b;
        b = (b + ((t << s) | (t >>> (32 - s)))) | 0;
      }
      a0 = (a0 + a) | 0; b0 = (b0 + b) | 0; c0 = (c0 + c) | 0; d0 = (d0 + d) | 0;
    }
    const out = new Uint8Array(16), ov = new DataView(out.buffer);
    [a0, b0, c0, d0].forEach((v, i) => ov.setInt32(i * 4, v, true));
    return out;
  }

  const K256 = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  // Big-endian padding shared by SHA-256 (64-byte blocks) and SHA-512 (128).
  function pad(msg, block, lenBytes) {
    const len = msg.length, total = Math.ceil((len + 1 + lenBytes) / block) * block;
    const p = new Uint8Array(total);
    p.set(msg);
    p[len] = 0x80;
    const dv = new DataView(p.buffer);
    const bits = len * 8;
    dv.setUint32(total - 4, bits >>> 0);
    dv.setUint32(total - 8, Math.floor(bits / 4294967296));
    return p;
  }

  function sha256(msg) {
    const p = pad(msg, 64, 8), dv = new DataView(p.buffer);
    const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    const W = new Uint32Array(64);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    for (let off = 0; off < p.length; off += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
        const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let i = 0; i < 64; i++) {
        const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + W[i]) | 0;
        const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
    }
    const out = new Uint8Array(32), ov = new DataView(out.buffer);
    H.forEach((v, i) => ov.setUint32(i * 4, v));
    return out;
  }

  // SHA-512 on 32-bit halves: hi and lo words side by side.
  const K512 = [
    "428a2f98d728ae22", "7137449123ef65cd", "b5c0fbcfec4d3b2f", "e9b5dba58189dbbc", "3956c25bf348b538", "59f111f1b605d019",
    "923f82a4af194f9b", "ab1c5ed5da6d8118", "d807aa98a3030242", "12835b0145706fbe", "243185be4ee4b28c", "550c7dc3d5ffb4e2",
    "72be5d74f27b896f", "80deb1fe3b1696b1", "9bdc06a725c71235", "c19bf174cf692694", "e49b69c19ef14ad2", "efbe4786384f25e3",
    "0fc19dc68b8cd5b5", "240ca1cc77ac9c65", "2de92c6f592b0275", "4a7484aa6ea6e483", "5cb0a9dcbd41fbd4", "76f988da831153b5",
    "983e5152ee66dfab", "a831c66d2db43210", "b00327c898fb213f", "bf597fc7beef0ee4", "c6e00bf33da88fc2", "d5a79147930aa725",
    "06ca6351e003826f", "142929670a0e6e70", "27b70a8546d22ffc", "2e1b21385c26c926", "4d2c6dfc5ac42aed", "53380d139d95b3df",
    "650a73548baf63de", "766a0abb3c77b2a8", "81c2c92e47edaee6", "92722c851482353b", "a2bfe8a14cf10364", "a81a664bbc423001",
    "c24b8b70d0f89791", "c76c51a30654be30", "d192e819d6ef5218", "d69906245565a910", "f40e35855771202a", "106aa07032bbd1b8",
    "19a4c116b8d2d0c8", "1e376c085141ab53", "2748774cdf8eeb99", "34b0bcb5e19b48a8", "391c0cb3c5c95a63", "4ed8aa4ae3418acb",
    "5b9cca4f7763e373", "682e6ff3d6b2b8a3", "748f82ee5defb2fc", "78a5636f43172f60", "84c87814a1f0ab72", "8cc702081a6439ec",
    "90befffa23631e28", "a4506cebde82bde9", "bef9a3f7b2c67915", "c67178f2e372532b", "ca273eceea26619c", "d186b8c721c0c207",
    "eada7dd6cde0eb1e", "f57d4f7fee6ed178", "06f067aa72176fba", "0a637dc5a2c898a6", "113f9804bef90dae", "1b710b35131c471b",
    "28db77f523047d84", "32caab7b40c72493", "3c9ebe0a15c9bebc", "431d67c49c100d4c", "4cc5d4becb3e42b6", "597f299cfc657e2a",
    "5fcb6fab3ad6faec", "6c44198c4a475817",
  ];
  const K512W = new Uint32Array(160);
  K512.forEach((h, i) => { K512W[2 * i] = parseInt(h.slice(0, 8), 16); K512W[2 * i + 1] = parseInt(h.slice(8), 16); });

  function sha512(msg) {
    const p = pad(msg, 128, 16), dv = new DataView(p.buffer);
    const H = new Uint32Array([
      0x6a09e667, 0xf3bcc908, 0xbb67ae85, 0x84caa73b, 0x3c6ef372, 0xfe94f82b, 0xa54ff53a, 0x5f1d36f1,
      0x510e527f, 0xade682d1, 0x9b05688c, 0x2b3e6c1f, 0x1f83d9ab, 0xfb41bd6b, 0x5be0cd19, 0x137e2179,
    ]);
    const W = new Uint32Array(160);
    // 64-bit helpers on (hi, lo) pairs; results land in rh/rl.
    let rh = 0, rl = 0;
    const add = (ah, al, bh, bl) => {
      const lo = (al >>> 0) + (bl >>> 0);
      rh = (ah + bh + Math.floor(lo / 4294967296)) >>> 0;
      rl = lo >>> 0;
    };
    const rotrH = (h, l, n) => (n < 32 ? (h >>> n) | (l << (32 - n)) : (l >>> (n - 32)) | (h << (64 - n))) >>> 0;
    const rotrL = (h, l, n) => (n < 32 ? (l >>> n) | (h << (32 - n)) : (h >>> (n - 32)) | (l << (64 - n))) >>> 0;
    const shrH = (h, l, n) => (h >>> n) >>> 0;
    const shrL = (h, l, n) => ((l >>> n) | (h << (32 - n))) >>> 0;
    for (let off = 0; off < p.length; off += 128) {
      for (let i = 0; i < 32; i++) W[i] = dv.getUint32(off + i * 4);
      for (let i = 16; i < 80; i++) {
        const xh = W[2 * (i - 15)], xl = W[2 * (i - 15) + 1];
        const s0h = rotrH(xh, xl, 1) ^ rotrH(xh, xl, 8) ^ shrH(xh, xl, 7);
        const s0l = rotrL(xh, xl, 1) ^ rotrL(xh, xl, 8) ^ shrL(xh, xl, 7);
        const yh = W[2 * (i - 2)], yl = W[2 * (i - 2) + 1];
        const s1h = rotrH(yh, yl, 19) ^ rotrH(yh, yl, 61) ^ shrH(yh, yl, 6);
        const s1l = rotrL(yh, yl, 19) ^ rotrL(yh, yl, 61) ^ shrL(yh, yl, 6);
        add(W[2 * (i - 16)], W[2 * (i - 16) + 1], s0h >>> 0, s0l >>> 0);
        add(rh, rl, W[2 * (i - 7)], W[2 * (i - 7) + 1]);
        add(rh, rl, s1h >>> 0, s1l >>> 0);
        W[2 * i] = rh; W[2 * i + 1] = rl;
      }
      const v = Array.from(H);
      for (let i = 0; i < 80; i++) {
        const [ah, al, bh, bl, ch, cl, dh, dl, eh, el, fh, fl, gh, gl, hh, hl] = v;
        const S1h = rotrH(eh, el, 14) ^ rotrH(eh, el, 18) ^ rotrH(eh, el, 41);
        const S1l = rotrL(eh, el, 14) ^ rotrL(eh, el, 18) ^ rotrL(eh, el, 41);
        const chh = (eh & fh) ^ (~eh & gh), chl = (el & fl) ^ (~el & gl);
        add(hh, hl, S1h >>> 0, S1l >>> 0);
        add(rh, rl, chh >>> 0, chl >>> 0);
        add(rh, rl, K512W[2 * i], K512W[2 * i + 1]);
        add(rh, rl, W[2 * i], W[2 * i + 1]);
        const t1h = rh, t1l = rl;
        const S0h = rotrH(ah, al, 28) ^ rotrH(ah, al, 34) ^ rotrH(ah, al, 39);
        const S0l = rotrL(ah, al, 28) ^ rotrL(ah, al, 34) ^ rotrL(ah, al, 39);
        const majh = (ah & bh) ^ (ah & ch) ^ (bh & ch), majl = (al & bl) ^ (al & cl) ^ (bl & cl);
        add(S0h >>> 0, S0l >>> 0, majh >>> 0, majl >>> 0);
        const t2h = rh, t2l = rl;
        add(dh, dl, t1h, t1l);
        const neh = rh, nel = rl;
        add(t1h, t1l, t2h, t2l);
        v[14] = gh; v[15] = gl; v[12] = fh; v[13] = fl; v[10] = eh; v[11] = el;
        v[8] = neh; v[9] = nel; v[6] = ch; v[7] = cl; v[4] = bh; v[5] = bl; v[2] = ah; v[3] = al;
        v[0] = rh; v[1] = rl;
      }
      for (let i = 0; i < 16; i += 2) { add(H[i], H[i + 1], v[i], v[i + 1]); H[i] = rh; H[i + 1] = rl; }
    }
    const out = new Uint8Array(64), ov = new DataView(out.buffer);
    H.forEach((x, i) => ov.setUint32(i * 4, x));
    return out;
  }

  function hmacSha256(key, msg) {
    if (key.length > 64) key = sha256(key);
    const k = new Uint8Array(64);
    k.set(key);
    const ipad = k.map((b) => b ^ 0x36), opad = k.map((b) => b ^ 0x5c);
    return sha256(concat(opad, sha256(concat(ipad, msg))));
  }

  const B64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  const to64 = (v, n) => {
    let s = "";
    while (n-- > 0) { s += B64[v & 0x3f]; v >>>= 6; }
    return s;
  };

  // md5-crypt, as in FreeBSD and OpenWrt: "$1$salt$hash".
  function md5crypt(pw, salt) {
    salt = salt.slice(0, 8);
    const P = utf8(pw), S = utf8(salt);
    const alt = md5(concat(P, S, P));
    const parts = [P, utf8("$1$"), S];
    for (let i = P.length; i > 0; i -= 16) parts.push(alt.slice(0, Math.min(16, i)));
    for (let i = P.length; i > 0; i >>= 1) parts.push(i & 1 ? new Uint8Array(1) : P.slice(0, 1));
    let f = md5(concat(...parts));
    for (let i = 0; i < 1000; i++) {
      const q = [];
      q.push(i & 1 ? P : f);
      if (i % 3) q.push(S);
      if (i % 7) q.push(P);
      q.push(i & 1 ? f : P);
      f = md5(concat(...q));
    }
    const g = (a, b, c) => (f[a] << 16) | (f[b] << 8) | f[c];
    const enc = to64(g(0, 6, 12), 4) + to64(g(1, 7, 13), 4) + to64(g(2, 8, 14), 4) +
      to64(g(3, 9, 15), 4) + to64(g(4, 10, 5), 4) + to64(f[11], 2);
    return "$1$" + salt + "$" + enc;
  }

  const ORDER256 = [[0, 10, 20], [21, 1, 11], [12, 22, 2], [3, 13, 23], [24, 4, 14], [15, 25, 5], [6, 16, 26], [27, 7, 17], [18, 28, 8], [9, 19, 29]];
  const ORDER512 = [[0, 21, 42], [22, 43, 1], [44, 2, 23], [3, 24, 45], [25, 46, 4], [47, 5, 26], [6, 27, 48], [28, 49, 7],
    [50, 8, 29], [9, 30, 51], [31, 52, 10], [53, 11, 32], [12, 33, 54], [34, 55, 13], [56, 14, 35], [15, 36, 57],
    [37, 58, 16], [59, 17, 38], [18, 39, 60], [40, 61, 19], [62, 20, 41]];

  // sha-crypt (Drepper): "$5$" with SHA-256, "$6$" with SHA-512, with an
  // optional "rounds=N$" before the salt.
  function shacrypt(pw, spec) {
    const is512 = spec.startsWith("$6$");
    const H = is512 ? sha512 : sha256, size = is512 ? 64 : 32, magic = is512 ? "$6$" : "$5$";
    let rest = spec.slice(3), rounds = 5000, custom = false;
    const m = rest.match(/^rounds=(\d+)\$/);
    if (m) {
      rounds = Math.min(999999999, Math.max(1000, parseInt(m[1], 10)));
      custom = true;
      rest = rest.slice(m[0].length);
    }
    const salt = rest.split("$")[0].slice(0, 16);
    const P = utf8(pw), S = utf8(salt);
    const B = H(concat(P, S, P));
    const a = [P, S];
    let i;
    for (i = P.length; i > size; i -= size) a.push(B);
    a.push(B.slice(0, i));
    for (i = P.length; i > 0; i >>= 1) a.push(i & 1 ? B : P);
    let A = H(concat(...a));
    const DP = H(concat(...Array(P.length).fill(P)));
    const Pseq = new Uint8Array(P.length);
    for (i = 0; i < P.length; i++) Pseq[i] = DP[i % size];
    const DS = H(concat(...Array(16 + A[0]).fill(S)));
    const Sseq = DS.slice(0, S.length);
    for (let r = 0; r < rounds; r++) {
      const q = [];
      q.push(r & 1 ? Pseq : A);
      if (r % 3) q.push(Sseq);
      if (r % 7) q.push(Pseq);
      q.push(r & 1 ? A : Pseq);
      A = H(concat(...q));
    }
    const g = (x, y, z) => (A[x] << 16) | (A[y] << 8) | A[z];
    let enc = "";
    for (const [x, y, z] of is512 ? ORDER512 : ORDER256) enc += to64(g(x, y, z), 4);
    enc += is512 ? to64(A[63], 2) : to64((A[31] << 8) | A[30], 3);
    return magic + (custom ? "rounds=" + rounds + "$" : "") + salt + "$" + enc;
  }

  function crypt(pw, spec) {
    if (spec.startsWith("$1$")) return md5crypt(pw, spec.slice(3).split("$")[0]);
    if (spec.startsWith("$5$") || spec.startsWith("$6$")) return shacrypt(pw, spec);
    throw new Error("unsupported password hash");
  }


  // ---- the form ----------------------------------------------------------

  const el = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };
  const clone = (v) => JSON.parse(JSON.stringify(v));
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const get = (obj, path) => path.split(".").reduce((o, k) => (o == null ? undefined : o[k]), obj);
  function set(obj, path, v) {
    const keys = path.split(".");
    let o = obj;
    for (const k of keys.slice(0, -1)) o = o[k] || (o[k] = {});
    o[keys[keys.length - 1]] = v;
  }

  const f = (key, label, type, opt) => Object.assign({ key, label, type }, opt || {});
  const SCHEMA = [
    { title: "Protection", fields: [
      f("expected_egress", "Traffic mode", "select", {
        options: [["", "Auto (detect)"], ["home", "Home"], ["direct", "Direct"], ["none", "No tunnel"]],
        hint: "Auto reads the router's exit node setting, its WireGuard client and Tailscale on every run. Home: traffic must exit at your home IP. Direct: a tunnel is set up but off. No tunnel: tunnel checks are skipped; everything else still runs.",
      }),
      f("kill_switch", "Kill switch", "bool", {
        hint: "Cuts all internet whenever the tunnel drops. Off: the page reports it loudly and the internet stays up.",
        confirmOn: "With the kill switch on, every device on this router loses the internet whenever the tunnel drops, until it comes back. To undo: turn it off here, or flip the switch toward the dot.",
      }),
    ] },
    { title: "Home", fields: [
      f("home_ip", "Home IP", "text", { placeholder: "203.0.113.7", hint: "Your home's public IPv4 address. In home mode, traffic must exit here." }),
      f("home_ipv6_prefix", "Home IPv6 prefix", "text", { placeholder: "2001:db8:1::/48", hint: "In home mode, a public IPv6 address outside this prefix fails." }),
    ] },
    { title: "Router", fields: [
      f("router_lan_ip", "LAN address", "text", { placeholder: "detected", hint: "Empty: detected automatically. Changes take effect after a restart." }),
      f("router_mac", "MAC address", "text", { placeholder: "aa:bb:cc:dd:ee:ff", hint: "Lets a laptop confirm its gateway really is this router." }),
    ] },
    { title: "Plex server", fields: [
      f("nas.host", "Tailnet IP", "text", { placeholder: "100.x.y.z", hint: "Leave empty without Plex; then pin a text on one of your services instead." }),
      f("nas.plex_port", "Plex port", "int"),
      f("nas.plex_machine_id", "Machine ID", "text", { hint: "From http://<server>:32400/identity. Proves the path reaches home before anything else is probed." }),
      f("nas.blocked_ports", "Must be blocked", "ints", { hint: "Ports that listen on the server but your Tailscale access rules must drop." }),
    ] },
    { title: "Exit node", fields: [
      f("exit_node.host", "Tailnet IP", "text", { placeholder: "100.x.y.z" }),
      f("exit_node.blocked_ports", "Must be blocked", "ints"),
    ] },
    { title: "Your services", services: true },
    { title: "Tailnet", fields: [
      f("tailnet_routes", "Subnet routes", "list", { placeholder: "192.168.50.0/24", hint: "Networks a tailnet node advertises, exactly as the admin console shows them." }),
      f("acl.blocked", "Also blocked", "list", { placeholder: "100.x.y.z:22", hint: "Extra ip:port targets your Tailscale access rules must drop." }),
    ] },
    { title: "DNS", fields: [
      f("dns.ad_domains", "Ad domains", "list", { hint: "Must be blocked by the router's DNS." }),
      f("dns.control_domain", "Control domain", "text", { hint: "Must resolve, proving DNS works at all." }),
      f("dns.resolver_cidrs", "Resolver ranges", "list"),
      f("dns.resolver_ptr_suffixes", "Resolver names", "list"),
    ] },
    { title: "Public IP services", observers: true },
    { title: "Speed", fields: [
      f("speed.url", "Test server", "text"),
      f("speed.min_1080p_mbps", "1080p needs", "float", { unit: "Mbps" }),
      f("speed.min_4k_mbps", "4K needs", "float", { unit: "Mbps" }),
    ] },
    { title: "Page", fields: [
      f("page.mask_ips", "Mask public IPs", "bool", { hint: "Shows a.b.x.x on the page and hides the Wi-Fi name, for a router lent to someone else." }),
    ] },
  ];

  const PROBES = {
    ping: { label: "ping", hint: "Answers a ping. The method used is reported.", fields: [] },
    tcp: { label: "tcp", hint: "The port accepts a connection.", fields: ["port"] },
    http: { label: "http", hint: "The page answers with this status, and this text if set. The first service with a text proves the path when there is no Plex server.", fields: ["port", "path", "status", "contains", "https"] },
    blocked: { label: "blocked", hint: "Your Tailscale access rules must drop this port. Needs a tcp or http service on the same host, to prove the host itself answers.", fields: ["port"] },
  };

  const S = {
    view: null,       // GET /api/config
    draft: null,      // edited copy of view.config
    errors: [],       // from a refused save
    notes: [],
    message: "", error: false,
    busy: false,
    tests: null,      // results of the last Test, by check id
    signingIn: false,
    confirmKill: false,
    suggest: {},      // detected values by config key, for the admin (see /api/config/suggestions)
    focus: "",        // a field to scroll to, when opened from a check's "Update in Settings"
    weakSalt: false,  // the last sign-in challenge used md5-crypt
  };
  let rootEl = null;

  async function api(method, path, body) {
    const res = await fetch(path, {
      method,
      headers: method === "GET" ? {} : { "Content-Type": "application/json", "X-Transmog": "1" },
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
    });
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data, retry: parseInt(res.headers.get("Retry-After") || "", 10) };
  }

  async function load() {
    const r = await api("GET", "/api/config");
    if (!r.ok) {
      S.view = null;
      S.message = r.data.error || "Settings are not available here.";
      S.error = true;
    } else {
      S.view = r.data;
      S.draft = clone(r.data.config);
      if (!S.draft.services) S.draft.services = [];
      await loadSuggestions();
    }
    render();
  }

  // Values the latest run detected for out-of-date settings (a changed home
  // IP, a new resolver range, a new Plex ID). Admin only: they are unmasked.
  async function loadSuggestions() {
    S.suggest = {};
    if (!editing()) return;
    const r = await api("GET", "/api/config/suggestions");
    if (r.ok) for (const s of r.data.suggestions || []) S.suggest[s.key] = s;
  }

  // Keys the latest run has a fix for, from the status page (values may be
  // masked there), so a signed-out visitor sees that one is waiting.
  function pendingFixes() {
    const latest = root.transmogLatest;
    const out = {};
    if (latest) {
      for (const f of latest.fixes || []) out[f.key] = "router";
      for (const r of latest.results) if (r.fix) out[r.fix.key] = r.id;
    }
    return out;
  }

  // suggestion renders the detected value under a field: "Use" puts it in
  // the draft (appended, for a list); Save validates and applies it as ever.
  function suggestion(fd, value) {
    const s = S.suggest[fd.key];
    if (editing() && s) {
      const list = Array.isArray(value);
      if (list ? value.includes(s.value) : value === s.value) return null;
      const p = el("p", "hint suggest");
      p.append(document.createTextNode("Detected " + (list ? "range " : "") + s.value + ": " + s.why + " (" + s.from + "). "));
      const use = el("button", "link", list ? "Add it" : "Use it");
      use.type = "button";
      use.addEventListener("click", () => {
        set(S.draft, fd.key, list ? value.concat([s.value]) : s.value);
        render();
      });
      p.appendChild(use);
      return p;
    }
    const from = pendingFixes()[fd.key];
    if (!editing() && from) return el("p", "hint suggest", "The latest run (" + from + ") detected a newer value. Sign in to use it.");
    return null;
  }

  const editing = () => S.view && S.view.edit.signed_in;
  const dirty = () => S.view && !same(minimize(S.draft, S.view.defaults), minimize(S.view.config, S.view.defaults));

  // What gets saved: only what differs from the defaults, so the file stays
  // short and a default that improves later reaches this router too.
  function minimize(v, d) {
    if (Array.isArray(v) || v === null || typeof v !== "object") return v;
    const out = {};
    for (const k of Object.keys(v)) {
      const dv = d ? d[k] : undefined;
      if (dv !== undefined && same(v[k], dv)) continue;
      if (Array.isArray(v[k]) && !v[k].length && (dv === null || dv === undefined)) continue; // [] and "none" agree
      const m = minimize(v[k], dv);
      if (m && typeof m === "object" && !Array.isArray(m) && !Object.keys(m).length) continue;
      out[k] = m;
    }
    return out;
  }

  function render() {
    if (!rootEl) return;
    const active = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.key : null;
    rootEl.replaceChildren();
    const head = el("div", "set-head");
    head.appendChild(el("h1", null, "Settings"));
    const sub = el("p", "when");
    if (S.view) {
      sub.textContent = "From " + S.view.path + (S.view.masked ? " · public addresses masked" : "");
    }
    head.appendChild(sub);
    rootEl.appendChild(head);
    rootEl.appendChild(authBar());
    if (S.message) rootEl.appendChild(el("p", "set-msg" + (S.error ? " error" : ""), S.message));
    if (S.notes.length) {
      const ul = el("ul", "set-notes");
      for (const n of S.notes) ul.appendChild(el("li", null, n));
      rootEl.appendChild(ul);
    }
    if (S.errors.length) {
      const box = el("div", "set-errors");
      box.appendChild(el("p", null, "Nothing was saved. Fix these first:"));
      const ul = el("ul");
      for (const e of S.errors) ul.appendChild(el("li", null, e));
      box.appendChild(ul);
      rootEl.appendChild(box);
    }
    if (S.copyText) {
      const ta = el("textarea", "set-copy");
      ta.value = S.copyText;
      ta.readOnly = true;
      ta.rows = Math.min(24, S.copyText.split("\n").length);
      ta.addEventListener("focus", () => ta.select());
      rootEl.appendChild(ta);
    }
    if (!S.view) return;
    for (const sec of SCHEMA) rootEl.appendChild(section(sec));
    rootEl.appendChild(actions());
    if (active) {
      const again = rootEl.querySelector('[data-key="' + CSS.escape(active) + '"]');
      if (again) again.focus();
    }
  }

  // ---- sign-in -----------------------------------------------------------

  function authBar() {
    const bar = el("div", "set-auth");
    const e = S.view ? S.view.edit : null;
    if (!e) return bar;
    if (e.signed_in) {
      bar.append(el("span", "who", "Signed in as the router admin."));
      const out = el("button", "link", "Sign out");
      out.type = "button";
      out.addEventListener("click", signOut);
      bar.append(out);
      return bar;
    }
    if (!e.available) {
      bar.append(el("span", "who", "View only: " + e.reason + "."));
      return bar;
    }
    if (!S.signingIn) {
      const b = el("button", null, "Sign in to edit");
      b.type = "button";
      b.addEventListener("click", () => { S.signingIn = true; render(); rootEl.querySelector("#set-pw").focus(); });
      bar.append(b, el("span", "who", "Viewing is open to anyone on this network; changes need the router admin password."));
      if (weakHash()) bar.append(weakNote());
      return bar;
    }
    const form = el("form", "set-signin");
    const pw = el("input");
    pw.type = "password";
    pw.id = "set-pw";
    pw.autocomplete = "current-password";
    pw.placeholder = "Router admin password";
    pw.setAttribute("aria-label", "Router admin password");
    const go = el("button", null, "Sign in");
    go.type = "submit";
    const cancel = el("button", "link", "Cancel");
    cancel.type = "button";
    cancel.addEventListener("click", () => { S.signingIn = false; S.message = ""; render(); });
    form.append(pw, go, cancel);
    form.addEventListener("submit", (ev) => { ev.preventDefault(); signIn(pw.value); });
    bar.append(form,
      el("p", "who", "Changes need the router admin password: they decide what the router checks and, with the kill switch, what it may block. " +
        "The password never leaves this device: it answers a one-time challenge."),
      el("p", "calvinball", "Settings have rules. This is not Calvinball."));
    if (viewerVia() === "LAN") {
      bar.append(el("p", "who", "This page is plain HTTP, so the rest of the session is not encrypted on the router's Wi-Fi. " +
        "That is fine on a network you trust; elsewhere, sign in over the tailnet."));
    }
    if (weakHash()) bar.append(weakNote());
    return bar;
  }

  // How this page is viewed ("LAN", "tailnet", ...), from the page's boot data.
  function viewerVia() {
    try {
      const b = JSON.parse(document.getElementById("boot").textContent);
      return (b.viewer && b.viewer.via) || "";
    } catch (e) { return ""; }
  }

  // The router keeps its admin password as md5-crypt ($1$): the server
  // flags it (edit.weak_hash), and so does the salt of a challenge.
  const weakHash = () => !!(S.view && S.view.edit && S.view.edit.weak_hash) || S.weakSalt;
  function weakNote() {
    return el("p", "hint warn weak-hash",
      "Your router stores this password in an older format (md5-crypt). Sign in over the tailnet or a " +
      "trusted network, and consider setting a new, long password in the router's admin page.");
  }

  async function signIn(password) {
    if (!password) return;
    S.message = "Checking…";
    S.error = false;
    render();
    const ch = await api("POST", "/api/auth/challenge");
    if (!ch.ok) return fail(ch.data.error || "Sign-in is not available.");
    S.weakSalt = String(ch.data.salt || "").startsWith("$1$");
    // Let the "Checking…" paint before the hashing blocks the thread.
    await new Promise((r) => setTimeout(r, 30));
    let hash;
    try {
      hash = crypt(password, ch.data.salt);
    } catch (e) {
      return fail(e.message);
    }
    const proof = hex(hmacSha256(utf8(hash), utf8(ch.data.nonce)));
    let r = await api("POST", "/api/auth/login", { nonce: ch.data.nonce, proof });
    if (r.status === 429 && r.retry > 0 && r.retry <= 30) {
      // A sign-in failed recently (perhaps someone else's), so attempts
      // wait a little; the nonce is still good, so try once more, and only
      // once.
      S.message = "Waiting " + r.retry + " s before trying again.";
      render();
      await new Promise((res) => setTimeout(res, r.retry * 1000 + 50));
      S.message = "Checking…";
      render();
      r = await api("POST", "/api/auth/login", { nonce: ch.data.nonce, proof });
    }
    if (!r.ok) return fail(r.data.error || "Sign-in failed.");
    S.signingIn = false;
    S.message = "";
    await load();
  }

  async function signOut() {
    await api("POST", "/api/auth/logout");
    S.errors = []; S.notes = []; S.tests = null;
    await load();
  }

  function fail(msg) {
    S.message = msg;
    S.error = true;
    render();
  }

  // ---- fields --------------------------------------------------------------

  function section(sec) {
    const box = el("section", "set-sec");
    box.appendChild(el("h2", null, sec.title));
    if (sec.services) box.appendChild(services());
    else if (sec.observers) box.appendChild(observers());
    else for (const fd of sec.fields) box.appendChild(fieldRow(fd));
    return box;
  }

  const errorsFor = (prefixes) => S.errors.filter((e) => prefixes.some((p) => e.startsWith(p)));

  function fieldRow(fd) {
    const row = el("div", "set-row");
    const id = "f-" + fd.key.replace(/\W/g, "-");
    const label = el("label", null, fd.label);
    label.htmlFor = id;
    const value = get(S.draft, fd.key);
    const input = control(fd, value, (v) => { set(S.draft, fd.key, v); refreshActions(); });
    input.id = id;
    const cell = el("div", "set-in");
    cell.appendChild(input);
    if (fd.unit) cell.appendChild(el("span", "unit", fd.unit));
    const empty = value === undefined || value === null || value === "" || (Array.isArray(value) && !value.length);
    if (empty && !editing() && fd.type !== "bool" && fd.type !== "select") cell.appendChild(el("span", "none", "none"));
    const def = get(S.view.defaults, fd.key);
    if (!empty && def !== undefined && def !== null && !(def === "" || (Array.isArray(def) && !def.length) || def === false) && same(value, def)) {
      cell.appendChild(el("span", "tag", "default"));
    }
    row.append(label, cell);
    const errs = errorsFor([fd.key, fd.key.replace(".", " ")]);
    const hint = el("p", "hint" + (errs.length ? " error" : ""), errs.length ? errs.join("; ") : fd.hint || "");
    row.appendChild(hint);
    if (errs.length) row.classList.add("bad");
    const sug = suggestion(fd, value);
    if (sug) {
      row.appendChild(sug);
      row.classList.add("suggested");
    }
    if (fd.confirmOn && S.confirmKill) row.appendChild(killConfirm(fd));
    if (S.focus === fd.key) {
      S.focus = "";
      requestAnimationFrame(() => {
        row.scrollIntoView({ block: "center" });
        row.classList.add("flash");
        setTimeout(() => row.classList.remove("flash"), 1600);
      });
    }
    return row;
  }

  function control(fd, value, onChange) {
    const ro = !editing();
    if (fd.type === "select") {
      const s = el("select");
      for (const [v, t] of fd.options) {
        const o = el("option", null, t);
        o.value = v;
        if ((value || "") === v) o.selected = true;
        s.appendChild(o);
      }
      s.disabled = ro;
      s.dataset.key = fd.key;
      s.addEventListener("change", () => onChange(s.value));
      return s;
    }
    if (fd.type === "bool") {
      const b = el("button", "toggle" + (value ? " on" : ""), value ? "on" : "off");
      b.type = "button";
      b.disabled = ro;
      b.setAttribute("aria-pressed", value ? "true" : "false");
      b.dataset.key = fd.key;
      b.addEventListener("click", () => {
        if (!value && fd.confirmOn) { S.confirmKill = true; render(); return; }
        onChange(!value);
        render();
      });
      return b;
    }
    const i = el("input");
    i.type = "text";
    i.spellcheck = false;
    i.autocapitalize = "off";
    i.readOnly = ro;
    i.dataset.key = fd.key;
    if (fd.placeholder && !ro) i.placeholder = fd.placeholder;
    if (fd.type === "int" || fd.type === "float") i.inputMode = "decimal";
    i.value = fd.type === "list" || fd.type === "ints" ? (value || []).join(", ") : value === undefined || value === null ? "" : String(value);
    i.addEventListener("input", () => onChange(parseValue(fd.type, i.value)));
    return i;
  }

  function parseValue(type, s) {
    s = s.trim();
    switch (type) {
      case "int": return s === "" ? 0 : Number.isFinite(+s) ? Math.trunc(+s) : s;
      case "float": return s === "" ? 0 : Number.isFinite(+s) ? +s : s;
      case "list": return s === "" ? [] : s.split(/[\s,]+/).filter(Boolean);
      case "ints": return s === "" ? [] : s.split(/[\s,]+/).filter(Boolean).map((x) => (Number.isFinite(+x) ? Math.trunc(+x) : x));
    }
    return s;
  }

  function killConfirm(fd) {
    const box = el("div", "set-confirm");
    box.appendChild(el("p", null, fd.confirmOn));
    const yes = el("button", null, "Turn the kill switch on");
    yes.type = "button";
    yes.addEventListener("click", () => { set(S.draft, fd.key, true); S.confirmKill = false; render(); });
    const no = el("button", "link", "Keep it off");
    no.type = "button";
    no.addEventListener("click", () => { S.confirmKill = false; render(); });
    box.append(yes, no);
    return box;
  }

  // ---- services --------------------------------------------------------------

  function services() {
    const wrap = el("div", "set-services");
    const list = S.draft.services;
    if (!list.length) {
      wrap.appendChild(el("p", "hint", "Your own gear, checked over the tailnet on every run: a Pi, Home Assistant, another NAS. Addresses must be tailnet IPs (100.x), the router, or inside a subnet route shared with the Plex server."));
    }
    if (list.length) wrap.appendChild(editing() ? serviceForms(list) : serviceTable(list));
    if (editing()) {
      const add = el("div", "set-add");
      add.appendChild(el("span", "hint", list.length >= 16 ? "At most 16 services." : "Add a service:"));
      if (list.length < 16) {
        for (const kind of Object.keys(PROBES)) {
          const b = el("button", "link", "+ " + kind);
          b.type = "button";
          b.title = PROBES[kind].hint;
          b.addEventListener("click", () => {
            const s = { name: "", host: "", probe: kind };
            if (kind !== "ping") s.port = kind === "http" ? 80 : 22;
            if (kind === "http") { s.path = "/"; s.status = 200; }
            list.push(s);
            render();
            const rows = rootEl.querySelectorAll(".svc");
            const last = rows[rows.length - 1];
            if (last) last.querySelector("input").focus();
          });
          add.appendChild(b);
        }
      }
      wrap.appendChild(add);
    }
    return wrap;
  }

  // What a service must do to pass, in words.
  function passesWhen(svc) {
    switch (svc.probe) {
      case "ping": return "it answers a ping";
      case "tcp": return "port " + (svc.port || "?") + " accepts a connection";
      case "http": {
        let t = "GET " + (svc.path || "/") + (svc.https ? " over https" : "") + " answers " + (svc.status || 200);
        if (svc.contains) t += " and contains “" + svc.contains + "”";
        return t;
      }
      case "blocked": {
        const ctl = (S.draft.services || []).find((x) => x.host === svc.host && (x.probe === "tcp" || x.probe === "http"));
        return "your Tailscale access rules drop port " + (svc.port || "?") + (ctl ? " (while " + ctl.name + " answers)" : "");
      }
    }
    return "";
  }

  // The latest run's result for a service, from the status page.
  function lastResult(name) {
    const latest = root.transmogLatest;
    if (!latest || !name) return null;
    return latest.results.find((r) => r.id === "svc-" + name) || null;
  }

  const MARK = { pass: "✓", warn: "!", fail: "✗", skip: "–" };

  // Viewing: a table, one service per row, with what a pass requires.
  function serviceTable(list) {
    const t = el("table", "set-table");
    const head = el("tr");
    for (const h of ["", "Name", "Probe", "Host", "Port", "Passes when"]) head.appendChild(el("th", null, h));
    t.appendChild(el("thead")).appendChild(head);
    const body = el("tbody");
    list.forEach((svc) => {
      const r = (S.tests && S.tests["svc-" + svc.name]) || lastResult(svc.name);
      const tr = el("tr");
      const m = el("td", "mark " + (r ? r.status : ""), r ? MARK[r.status] : "");
      if (r) m.title = (r.value ? r.value + ": " : "") + (r.detail || "");
      tr.append(m, el("td", null, svc.name), el("td", "muted", svc.probe), el("td", "num", svc.host),
        el("td", "num", svc.port ? String(svc.port) : "–"), el("td", "muted", passesWhen(svc)));
      body.appendChild(tr);
    });
    t.appendChild(body);
    return t;
  }

  // Editing: each service as labeled fields, aligned from one to the next.
  function serviceForms(list) {
    const box = el("div");
    list.forEach((svc, i) => box.appendChild(serviceRow(svc, i)));
    return box;
  }

  function field(label, input, cls) {
    const f = el("label", "fld" + (cls ? " " + cls : ""));
    f.append(el("span", "fld-label", label), input);
    return f;
  }

  function serviceRow(svc, i) {
    const row = el("div", "svc");
    const errs = S.errors.filter((e) => (svc.name && e.startsWith('services "' + svc.name + '"')) || e.startsWith("services[" + i + "]"));
    if (errs.length) row.classList.add("bad");
    const test = S.tests && svc.name ? S.tests["svc-" + svc.name] : null;

    const inp = (key, ph, parse) => {
      const x = el("input");
      x.value = svc[key] === undefined || svc[key] === null ? "" : String(svc[key]);
      x.placeholder = ph;
      x.spellcheck = false;
      x.autocapitalize = "off";
      x.dataset.key = "svc" + i + key;
      x.addEventListener("input", () => {
        const v = parse ? parse(x.value) : x.value.trim();
        if (v === "" || v === undefined) delete svc[key]; else svc[key] = v;
        const pw = row.querySelector(".svc-passes");
        if (pw) pw.textContent = "Passes when " + passesWhen(svc) + ".";
        refreshActions();
      });
      return x;
    };
    const num = (s) => (s.trim() === "" ? undefined : Number.isFinite(+s) ? Math.trunc(+s) : s.trim());

    const probe = el("select");
    for (const k of Object.keys(PROBES)) {
      const o = el("option", null, k);
      o.value = k;
      if (svc.probe === k) o.selected = true;
      probe.appendChild(o);
    }
    probe.addEventListener("change", () => {
      svc.probe = probe.value;
      for (const k of ["port", "path", "status", "contains", "https"]) if (!PROBES[svc.probe].fields.includes(k)) delete svc[k];
      if (svc.probe !== "ping" && !svc.port) svc.port = svc.probe === "http" ? 80 : 22;
      if (svc.probe === "http") { svc.path = svc.path || "/"; svc.status = svc.status || 200; }
      render();
    });

    const line = el("div", "svc-fields");
    line.append(
      el("span", "mark " + (test ? test.status : ""), test ? MARK[test.status] : ""),
      field("Name", inp("name", "hass", (v) => v.trim().toLowerCase())),
      field("Probe", probe),
      field("Host", inp("host", "100.x.y.z"), "wide"),
    );
    if (PROBES[svc.probe] && PROBES[svc.probe].fields.includes("port")) line.appendChild(field("Port", inp("port", "8123", num)));
    else line.appendChild(el("span"));
    const rm = el("button", "link svc-rm", "Remove");
    rm.type = "button";
    rm.addEventListener("click", () => { S.draft.services.splice(i, 1); render(); });
    line.appendChild(rm);
    row.appendChild(line);

    if (svc.probe === "http") {
      const more = el("div", "svc-fields http");
      const tls = el("select");
      for (const v of ["http", "https"]) {
        const o = el("option", null, v);
        o.value = v;
        if ((svc.https ? "https" : "http") === v) o.selected = true;
        tls.appendChild(o);
      }
      tls.title = "https verifies the certificate; a self-signed one fails, visibly";
      tls.addEventListener("change", () => { if (tls.value === "https") svc.https = true; else delete svc.https; render(); });
      // Same columns as the line above: Path under Name, Scheme under
      // Probe, the text under Host, the status under Port.
      more.append(el("span"), field("Path", inp("path", "/")), field("Scheme", tls),
        field("Page must contain", inp("contains", "optional text"), "wide"), field("Expect status", inp("status", "200", num)), el("span"));
      row.appendChild(more);
    }
    const hint = el("p", "hint svc-hint" + (errs.length ? " error" : test ? " " + test.status : ""));
    if (errs.length) hint.textContent = errs.join("; ");
    else if (test) hint.textContent = (test.value ? test.value + ": " : "") + (test.detail || "");
    else {
      hint.classList.add("svc-passes");
      hint.textContent = "Passes when " + passesWhen(svc) + ".";
    }
    row.appendChild(hint);
    return row;
  }

  // ---- observers ---------------------------------------------------------------

  function observers() {
    const wrap = el("div", "set-observers");
    wrap.appendChild(el("p", "hint", "Services that report your public IP, each run by a different operator. At least two must agree before the public IP check can pass."));
    for (const fam of ["observers_v4", "observers_v6"]) {
      const list = S.draft.egress[fam] || (S.draft.egress[fam] = []);
      const t = el("table", "set-table obs");
      const cap = el("caption", null, fam === "observers_v4" ? "IPv4" : "IPv6");
      t.appendChild(cap);
      const head = el("tr");
      for (const h of ["URL", "Operator", "Format", ""]) head.appendChild(el("th", null, h));
      t.appendChild(el("thead")).appendChild(head);
      const body = el("tbody");
      list.forEach((o, i) => {
        const tr = el("tr");
        if (!editing()) {
          tr.append(el("td", "url", o.url), el("td", null, o.operator), el("td", "muted", o.format), el("td"));
        } else {
          const inp = (key, ph) => {
            const x = el("input");
            x.value = o[key] || "";
            x.placeholder = ph;
            x.spellcheck = false;
            x.dataset.key = fam + i + key;
            x.setAttribute("aria-label", ph);
            x.addEventListener("input", () => { o[key] = x.value.trim(); refreshActions(); });
            return x;
          };
          const fmt = el("select");
          for (const v of ["text", "trace"]) {
            const op = el("option", null, v);
            op.value = v;
            if (o.format === v) op.selected = true;
            fmt.appendChild(op);
          }
          fmt.addEventListener("change", () => { o.format = fmt.value; refreshActions(); });
          const rm = el("button", "link", "Remove");
          rm.type = "button";
          rm.addEventListener("click", () => { list.splice(i, 1); render(); });
          const td = (n) => { const c = el("td"); c.appendChild(n); return c; };
          tr.append(td(inp("url", "https://…")), td(inp("operator", "operator")), td(fmt), td(rm));
        }
        body.appendChild(tr);
      });
      t.appendChild(body);
      wrap.appendChild(t);
      if (editing()) {
        const add = el("button", "link", "+ observer");
        add.type = "button";
        add.addEventListener("click", () => { list.push({ url: "", operator: "", format: "text" }); render(); });
        wrap.appendChild(add);
      }
    }
    return wrap;
  }

  // ---- test, save, revert, copy ----------------------------------------------

  function actions() {
    const bar = el("div", "set-actions");
    bar.id = "set-actions";
    fillActions(bar);
    return bar;
  }

  function refreshActions() {
    const bar = rootEl && rootEl.querySelector("#set-actions");
    if (bar) fillActions(bar);
  }

  function fillActions(bar) {
    bar.replaceChildren();
    const ed = editing();
    const isDirty = dirty();
    bar.classList.toggle("dirty", ed && isDirty);
    if (ed) {
      const test = el("button", null, "Test services");
      test.type = "button";
      test.disabled = S.busy || !(S.draft.services || []).length;
      test.title = "Run each service probe once with these settings, saving nothing";
      test.addEventListener("click", runTest);
      const save = el("button", "primary", "Save");
      save.type = "button";
      save.disabled = S.busy || !isDirty;
      save.addEventListener("click", save_);
      bar.append(test, save);
      if (isDirty) {
        const undo = el("button", "link", "Discard changes");
        undo.type = "button";
        undo.addEventListener("click", () => { S.draft = clone(S.view.config); S.errors = []; S.tests = null; render(); });
        bar.append(undo);
      }
      if (S.view.edit.backup && !isDirty) {
        const rev = el("button", "link", "Restore the previous version");
        rev.type = "button";
        rev.disabled = S.busy;
        rev.addEventListener("click", revert);
        bar.append(rev);
      }
    }
    const copy = el("button", "link", "Copy JSON");
    copy.type = "button";
    copy.title = "The config as it would be saved: only what differs from the defaults";
    copy.addEventListener("click", copyJSON);
    bar.append(copy);
    if (ed && isDirty) bar.append(el("span", "status", "Unsaved changes"));
  }

  const payload = () => minimize(S.draft, S.view.defaults);

  async function runTest() {
    S.busy = true; S.message = "Testing…"; S.error = false; S.errors = [];
    render();
    const r = await api("POST", "/api/config/test", payload());
    S.busy = false;
    if (r.status === 422) {
      S.errors = r.data.errors || [];
      S.message = "";
    } else if (!r.ok) {
      S.message = r.data.error || "Test failed.";
      S.error = true;
    } else {
      S.tests = {};
      for (const res of r.data.results || []) S.tests[res.id] = res;
      const n = Object.values(S.tests).filter((x) => x.status === "pass").length;
      S.message = "Tested: " + n + " of " + Object.keys(S.tests).length + " passed. Nothing was saved.";
      S.error = n !== Object.keys(S.tests).length;
    }
    render();
  }

  async function save_() {
    S.busy = true; S.message = "Saving…"; S.error = false; S.errors = []; S.notes = [];
    render();
    const r = await api("POST", "/api/config", payload());
    S.busy = false;
    if (r.status === 422) {
      S.errors = r.data.errors || [];
      S.message = "";
      render();
      return;
    }
    if (!r.ok) return fail(r.data.error || "Save failed.");
    S.notes = r.data.notes || [];
    S.message = "Saved. Checks are running with the new settings.";
    await load();
  }

  async function revert() {
    S.busy = true;
    render();
    const r = await api("POST", "/api/config/revert");
    S.busy = false;
    if (!r.ok) return fail(r.data.error || "Restore failed.");
    S.notes = r.data.notes || [];
    S.message = "Restored the previous version. Restore again to undo.";
    S.tests = null;
    await load();
  }

  // Copies the config. The router serves plain http, where browsers may
  // refuse both clipboard routes; then the JSON is shown to copy by hand,
  // rather than claiming a copy that did not happen.
  async function copyJSON() {
    const text = JSON.stringify(payload(), null, 2) + "\n";
    let copied = false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        copied = true;
      }
    } catch (e) { /* try the older route */ }
    if (!copied) {
      const ta = el("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try { copied = document.execCommand("copy"); } catch (e) { copied = false; }
      ta.remove();
    }
    S.copyText = copied ? "" : text;
    S.message = copied ? "Copied the config as JSON." : "Your browser blocked copying here; select the JSON below.";
    S.error = false;
    render();
  }

  const settingsApi = {
    // focus names a field to scroll to (from a check's "Update in Settings").
    mount(container, focus) {
      rootEl = container;
      S.focus = focus || "";
      if (!S.view) load();
      else loadSuggestions().then(render);
    },
  };

  const cryptApi = { md5, sha256, sha512, hmacSha256, crypt, hex, utf8 };
  if (typeof module !== "undefined" && module.exports) {
    module.exports = cryptApi;
    return;
  }
  root.transmogSettings = settingsApi;
})(typeof window !== "undefined" ? window : globalThis);
