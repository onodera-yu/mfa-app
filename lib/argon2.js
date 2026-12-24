// Argon2id (RFC 9106, version 0x13, 並列度 1)。WebCrypto にないため、他アプリのバックアップを開く用途に限って自前で持つ。
const IV = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];
const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];
// 4x4 の状態の縦4列と斜め4列
const LANES = [
  [0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15],
  [0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14],
];

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}
const le32 = (...numbers) => {
  const view = new DataView(new ArrayBuffer(numbers.length * 4));
  numbers.forEach((n, i) => view.setUint32(i * 4, n, true));
  return new Uint8Array(view.buffer);
};

export function blake2b(input, length = 64) {
  const h = BigUint64Array.from(IV);
  h[0] ^= 0x01010000n ^ BigInt(length);
  const v = new BigUint64Array(16); // 代入時に 64bit に丸められる
  const rotate = (x, n) => (x >> n) | (x << (64n - n));
  const blocks = Math.max(1, Math.ceil(input.length / 128));
  const padded = new Uint8Array(blocks * 128);
  padded.set(input);
  const view = new DataView(padded.buffer);
  for (let block = 0; block < blocks; block++) {
    const last = block === blocks - 1;
    v.set(h);
    v.set(IV, 8);
    v[12] ^= BigInt(last ? input.length : (block + 1) * 128);
    if (last) v[14] = ~v[14];
    const m = Array.from({ length: 16 }, (_, i) => view.getBigUint64(block * 128 + i * 8, true));
    for (let round = 0; round < 12; round++) {
      const s = SIGMA[round % 10];
      LANES.forEach(([a, b, c, d], i) => {
        v[a] += v[b] + m[s[2 * i]];
        v[d] = rotate(v[d] ^ v[a], 32n);
        v[c] += v[d];
        v[b] = rotate(v[b] ^ v[c], 24n);
        v[a] += v[b] + m[s[2 * i + 1]];
        v[d] = rotate(v[d] ^ v[a], 16n);
        v[c] += v[d];
        v[b] = rotate(v[b] ^ v[c], 63n);
      });
    }
    for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
  }
  const out = new DataView(new ArrayBuffer(64));
  h.forEach((word, i) => out.setBigUint64(i * 8, word, true));
  return new Uint8Array(out.buffer, 0, length);
}

// 可変長ハッシュ H'（RFC 9106 3.3）
function longHash(input, length) {
  const seeded = concat(le32(length), input);
  if (length <= 64) return blake2b(seeded, length);
  const out = new Uint8Array(length);
  let v = blake2b(seeded);
  let at = 0;
  for (; length - at > 64; at += 32) {
    out.set(v.subarray(0, 32), at);
    v = blake2b(v, Math.min(64, length - at - 32));
  }
  out.set(v, at);
  return out;
}

const WORDS = 256; // 1ブロック 1024 バイト = 64bit 値 128個（下位、上位の順に 32bit ずつ）
const q = new Uint32Array(WORDS);

function mulHigh(a, b) {
  const [al, ah, bl, bh] = [a & 0xffff, a >>> 16, b & 0xffff, b >>> 16];
  const t = ah * bl + ((al * bl) >>> 16);
  const u = al * bh + (t & 0xffff);
  return ah * bh + (t >>> 16) + (u >>> 16);
}

// q[a] += q[b] + 2 * 下位32bit同士の積
function mulAdd(a, b) {
  const [al, bl] = [q[a], q[b]];
  const low = Math.imul(al, bl) >>> 0;
  const high = mulHigh(al, bl);
  const sum = al + bl + ((low << 1) >>> 0);
  q[a] = sum;
  q[a + 1] = q[a + 1] + q[b + 1] + ((high << 1) | (low >>> 31)) + Math.floor(sum / 2 ** 32);
}

// q[a] = (q[a] ^ q[b]) を n ビット右回転。n は 1〜31 のみ（32 と 63 は swap で表す）
function xorRotate(a, b, n, swap) {
  let low = q[a] ^ q[b];
  let high = q[a + 1] ^ q[b + 1];
  if (swap) [low, high] = [high, low];
  q[a] = n ? (low >>> n) | (high << (32 - n)) : low;
  q[a + 1] = n ? (high >>> n) | (low << (32 - n)) : high;
}

function mix(a, b, c, d) {
  mulAdd(a, b);
  xorRotate(d, a, 0, true); // 32
  mulAdd(c, d);
  xorRotate(b, c, 24, false);
  mulAdd(a, b);
  xorRotate(d, a, 16, false);
  mulAdd(c, d);
  xorRotate(b, c, 31, true); // 63
}

// 行ごと・列ごとに処理する 16個の 64bit 値の位置
const GROUPS = [];
for (let i = 0; i < 8; i++) GROUPS.push(Array.from({ length: 16 }, (_, k) => 2 * (i * 16 + k)));
for (let i = 0; i < 8; i++) GROUPS.push(Array.from({ length: 16 }, (_, k) => 2 * (i * 2 + (k >> 1) * 16 + (k & 1))));
const MIXES = GROUPS.flatMap((group) => LANES.map((lane) => lane.map((i) => group[i])));

// memory の out 番目 = 圧縮(x, y)。2周目以降は元の値にも重ねる
const r = new Uint32Array(WORDS);
function compress(memory, x, y, out, keep) {
  for (let i = 0; i < WORDS; i++) q[i] = r[i] = memory[x + i] ^ memory[y + i];
  for (const [a, b, c, d] of MIXES) mix(a, b, c, d);
  for (let i = 0; i < WORDS; i++) memory[out + i] = q[i] ^ r[i] ^ (keep ? memory[out + i] : 0);
}

export function argon2id(password, salt, { passes, memory: kib, length }) {
  const segment = Math.floor(kib / 4);
  const lane = segment * 4;
  if (segment < 2) throw new RangeError('メモリ量が小さすぎます');
  const h0 = blake2b(concat(
    le32(1, length, kib, passes, 0x13, 2, password.length), password, le32(salt.length), salt, le32(0, 0),
  ));
  const memory = new Uint32Array(lane * WORDS);
  const toWords = (bytes) => {
    const view = new DataView(bytes.buffer, bytes.byteOffset);
    return Uint32Array.from({ length: WORDS }, (_, i) => view.getUint32(i * 4, true));
  };
  for (const i of [0, 1]) memory.set(toWords(longHash(concat(h0, le32(i, 0)), 1024)), i * WORDS);

  // 前半は参照位置をパスワードに依存させない。zero, input, 途中結果, 参照位置 の4ブロックを使う
  const address = new Uint32Array(4 * WORDS);
  for (let pass = 0; pass < passes; pass++) {
    for (let slice = 0; slice < 4; slice++) {
      const independent = pass === 0 && slice < 2;
      if (independent) {
        address.fill(0);
        [pass, 0, slice, lane, passes, 2].forEach((n, i) => { address[WORDS + 2 * i] = n; });
      }
      for (let i = 0; i < segment; i++) {
        if (independent && i % 128 === 0) {
          address[WORDS + 12] += 1;
          compress(address, 0, WORDS, 2 * WORDS, false);
          compress(address, 0, 2 * WORDS, 3 * WORDS, false);
        }
        if (pass === 0 && slice === 0 && i < 2) continue;
        const current = slice * segment + i;
        const previous = (current + lane - 1) % lane;
        const random = independent ? address[3 * WORDS + 2 * (i % 128)] : memory[previous * WORDS];
        const size = (pass === 0 ? slice * segment : lane - segment) + i - 1;
        const back = mulHigh(size, mulHigh(random, random));
        const start = pass === 0 || slice === 3 ? 0 : (slice + 1) * segment;
        const reference = (start + size - 1 - back) % lane;
        compress(memory, previous * WORDS, reference * WORDS, current * WORDS, pass > 0);
      }
    }
  }
  const last = memory.subarray((lane - 1) * WORDS);
  return longHash(le32(...last), length);
}
