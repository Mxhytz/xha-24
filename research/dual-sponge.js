'use strict';

/**
 * XHA-24-DS: a coupled dual-lane sponge, research prototype.
 *
 * STATUS: hypothesis. This is not part of the public API, has no security
 * proof, and is not claimed to be stronger than the single-lane sponge. It
 * exists to test one question: does coupling two permutation states through a
 * cheap cross-mix improve multi-block diffusion at a measurable cost?
 *
 * Construction:
 *
 *   two states A and B, each 4*cols bytes
 *   rate = 2*cols bytes
 *   absorb each padded block into both rate halves
 *   pi(A), pi(B), then a bijective cross-mix on the rate halves
 *   finalise by injecting the length into both capacities, permuting, and
 *   squeezing rate(A) XOR rate(B)
 *
 * The cost is two permutation calls per block instead of one. The output rate
 * is unchanged. No collision, preimage, differential or side-channel claim is
 * made. See research/dual-sponge.md for the test plan and kill criteria.
 */

const { permute, ROUNDS } = require('../src/permutation');
const { InvalidArgumentError } = require('../src/errors');
const { pad } = require('../src/sponge');
const { toBytes, u64be } = require('../src/util');

const LANE_A = 0xe1;
const LANE_B = 0xe2;

function checkCols(cols) {
  if (cols !== 32 && cols !== 64 && cols !== 128) {
    throw new InvalidArgumentError('cols must be 32, 64 or 128');
  }
}

function crossMix(a, b, rate) {
  // A bijective Feistel-like mix over GF(2). The rotation and the one-byte
  // offset stop the two lanes from staying byte-aligned. It is linear by
  // design: the permutation supplies the nonlinearity, and a linear mix is
  // cheap to audit.
  const y = b.slice(0, rate);
  for (let i = 0; i < rate; i++) {
    const x = a[i];
    const next = y[(i + 1) % rate];
    a[i] = next;
    b[i] = (x ^ ((next << 1) | (next >>> 7))) & 0xff;
  }
}

class DualSponge {
  constructor(cols, rounds = ROUNDS, permuteFn = permute) {
    checkCols(cols);
    if (!Number.isInteger(rounds) || rounds < 1) {
      throw new InvalidArgumentError('rounds must be a positive integer');
    }
    this.cols = cols;
    this.rate = 2 * cols;
    this.rounds = rounds;
    this.permuteFn = permuteFn;
    this.a = new Uint8Array(4 * cols);
    this.b = new Uint8Array(4 * cols);
    this.a[this.rate] = LANE_A;
    this.b[this.rate] = LANE_B;
  }

  absorb(data) {
    const input = toBytes(data);
    const paddedA = pad(input, this.rate, LANE_A);
    const paddedB = pad(input, this.rate, LANE_B);
    for (let off = 0; off < paddedA.length; off += this.rate) {
      for (let i = 0; i < this.rate; i++) {
        this.a[i] ^= paddedA[off + i];
        this.b[i] ^= paddedB[off + i];
      }
      this.permuteFn(this.a, this.cols, this.rounds);
      this.permuteFn(this.b, this.cols, this.rounds);
      crossMix(this.a, this.b, this.rate);
    }
    return this;
  }

  finalise(inputLength, outLen) {
    const len = u64be(inputLength);
    for (let i = 0; i < len.length; i++) {
      this.a[this.rate + 1 + i] ^= len[i];
      this.b[this.rate + 3 + ((i + 1) % len.length)] ^= len[i];
    }
    this.permuteFn(this.a, this.cols, this.rounds);
    this.permuteFn(this.b, this.cols, this.rounds);
    crossMix(this.a, this.b, this.rate);

    const out = new Uint8Array(outLen);
    let off = 0;
    while (off < outLen) {
      const n = Math.min(this.rate, outLen - off);
      for (let i = 0; i < n; i++) out[off + i] = this.a[i] ^ this.b[i];
      off += n;
      if (off < outLen) {
        this.permuteFn(this.a, this.cols, this.rounds);
        this.permuteFn(this.b, this.cols, this.rounds);
        crossMix(this.a, this.b, this.rate);
      }
    }
    return out;
  }

  destroy() {
    this.a.fill(0);
    this.b.fill(0);
    return this;
  }
}

function hash(cols, data, outLen = cols, rounds = ROUNDS, permuteFn = permute) {
  checkCols(cols);
  if (!Number.isInteger(outLen) || outLen < 0) {
    throw new InvalidArgumentError('outLen must be a non-negative integer');
  }
  const input = toBytes(data);
  const state = new DualSponge(cols, rounds, permuteFn);
  try {
    state.absorb(input);
    return state.finalise(input.length, outLen);
  } finally {
    state.destroy();
  }
}

module.exports = { DualSponge, crossMix, hash, LANE_A, LANE_B };
