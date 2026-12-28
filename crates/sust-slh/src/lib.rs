//! SLH-DSA-SHA2-128s and -128f verification (FIPS 205), written so that it can
//! be paused and resumed between Solana transactions.
//!
//! This crate only verifies. It never touches secret keys, so it has no
//! constant-time requirements. Its correctness is checked by differential
//! tests against RustCrypto `slh-dsa`, `@noble/post-quantum` and the NIST ACVP
//! vectors (see `difftest/`).
//!
//! The SHA-256 implementation is supplied by the caller through [`Sha256`]:
//! on chain it is the `sol_sha256` syscall, off chain it is the `sha2` crate.
//!
//! Verification is split into [`STAGES`] (128s) or [`FAST_STAGES`] (128f):
//!   * stage 0      message digest (H_msg) and the FORS public key
//!   * stages 1..=7 (128s) or 1..=22 (128f) one XMSS layer each
//! Use [`State::accepted`] for 128s and [`State::accepted_fast`] for 128f.
//! The caller must bind the parameter set and inputs to the session: the
//! serialized state does not encode which parameter set is being verified.

#![no_std]
#![forbid(unsafe_code)]

/// Security parameter n in bytes.
pub const N: usize = 16;
/// Public key: PK.seed || PK.root.
pub const PK_LEN: usize = 2 * N;
/// 128s signature: R || SIG_FORS || SIG_HT.
pub const SIG_LEN: usize = Small::SIG_LEN;
/// Number of resumable 128s stages.
pub const STAGES: u8 = Small::STAGES;
/// 128f signature: R || SIG_FORS || SIG_HT (17,088 bytes).
pub const FAST_SIG_LEN: usize = Fast::SIG_LEN;
/// Number of resumable 128f stages.
pub const FAST_STAGES: u8 = Fast::STAGES;

const LEN1: usize = 32; // WOTS+ message digits (base 16)
const LEN: usize = 35; // LEN1 + 3 checksum digits
const W_MINUS_1: u8 = 15;

// FIPS 205 Table 2: layers, XMSS height, FORS height, FORS tree count.
struct Params<const D: usize, const H_PRIME: usize, const A: usize, const K: usize>;
type Small = Params<7, 9, 12, 14>;
type Fast = Params<22, 3, 6, 33>;

const WOTS_HASH: u8 = 0;
const WOTS_PK: u8 = 1;
const TREE: u8 = 2;
const FORS_TREE: u8 = 3;
const FORS_ROOTS: u8 = 4;

/// SHA-256 over the concatenation of `parts`.
pub trait Sha256 {
    fn hashv(parts: &[&[u8]]) -> [u8; 32];
}

/// Compressed address ADRSc (FIPS 205 section 11.2), 22 bytes:
/// layer (1) || tree (8) || type (1) || three 4-byte words.
#[derive(Clone, Copy)]
struct Adrs([u8; 22]);

impl Adrs {
    fn new(layer: u8, tree: u64) -> Self {
        let mut a = [0u8; 22];
        a[0] = layer;
        a[1..9].copy_from_slice(&tree.to_be_bytes());
        Adrs(a)
    }
    fn set_type_and_clear(&mut self, t: u8) {
        self.0[9] = t;
        self.0[10..22].fill(0);
    }
    /// Word 1: key pair address.
    fn set_keypair(&mut self, v: u32) {
        self.0[10..14].copy_from_slice(&v.to_be_bytes());
    }
    /// Word 2: chain address (WOTS) or tree height (TREE, FORS_TREE).
    fn set_word2(&mut self, v: u32) {
        self.0[14..18].copy_from_slice(&v.to_be_bytes());
    }
    /// Word 3: hash address (WOTS) or tree index (TREE, FORS_TREE).
    fn set_word3(&mut self, v: u32) {
        self.0[18..22].copy_from_slice(&v.to_be_bytes());
    }
}

const ZERO_PAD: [u8; 64 - N] = [0u8; 64 - N];

/// F, H and T_l for the SHA2 category-1 parameter sets:
/// Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRSc || a || b)).
#[inline]
fn thash<S: Sha256>(pk_seed: &[u8], adrs: &Adrs, a: &[u8], b: &[u8]) -> [u8; N] {
    let full = S::hashv(&[pk_seed, &ZERO_PAD, &adrs.0, a, b]);
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
}

/// Progress of one verification. Small enough to store in an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    /// Next stage to run; ends at `STAGES` (128s) or `FAST_STAGES` (128f).
    pub stage: u8,
    /// FORS public key after stage 0, then the root of each XMSS layer.
    pub node: [u8; N],
    /// Tree index for the next XMSS layer.
    pub idx_tree: u64,
    /// Leaf index for the next XMSS layer.
    pub idx_leaf: u16,
}

impl State {
    pub const fn new() -> Self {
        State {
            stage: 0,
            node: [0u8; N],
            idx_tree: 0,
            idx_leaf: 0,
        }
    }

    /// Completion of a 128s verification only.
    pub fn is_done(&self) -> bool {
        self.stage >= STAGES
    }

    /// True only if every 128s stage has run and the computed root equals PK.root.
    pub fn accepted(&self, pk: &[u8; PK_LEN]) -> bool {
        self.is_done() && self.node[..] == pk[N..]
    }

    /// Runs the next stage. `m_prime` is the message as FIPS 205 passes it to
    /// `slh_verify_internal`, given as up to four parts that are concatenated.
    /// It is only read in stage 0. Returns `false` if there was nothing to do.
    pub fn step<S: Sha256>(
        &mut self,
        pk: &[u8; PK_LEN],
        sig: &[u8; SIG_LEN],
        m_prime: &[&[u8]; 4],
    ) -> bool {
        Small::step::<S>(self, pk, sig, m_prime)
    }

    /// Runs one 128f stage, with the same message convention as [`Self::step`].
    /// Returns `false` once all 23 stages have run. Do not mix with `step`.
    pub fn step_fast<S: Sha256>(
        &mut self,
        pk: &[u8; PK_LEN],
        sig: &[u8; FAST_SIG_LEN],
        m_prime: &[&[u8]; 4],
    ) -> bool {
        Fast::step::<S>(self, pk, sig, m_prime)
    }

    /// True only at the end of 128f verification with a matching PK.root.
    pub fn accepted_fast(&self, pk: &[u8; PK_LEN]) -> bool {
        self.stage == FAST_STAGES && self.node[..] == pk[N..]
    }
}

impl<const D: usize, const H_PRIME: usize, const A: usize, const K: usize>
    Params<D, H_PRIME, A, K>
{
    const STAGES: u8 = 1 + D as u8;
    const FORS_SIG_LEN: usize = K * (A + 1) * N;
    const XMSS_SIG_LEN: usize = (LEN + H_PRIME) * N;
    const SIG_LEN: usize = N + Self::FORS_SIG_LEN + D * Self::XMSS_SIG_LEN;
    const MD_LEN: usize = (K * A).div_ceil(8);
    const TREE_BITS: usize = (D - 1) * H_PRIME;
    const TREE_LEN: usize = Self::TREE_BITS.div_ceil(8);
    const LEAF_LEN: usize = H_PRIME.div_ceil(8);
    const M_LEN: usize = Self::MD_LEN + Self::TREE_LEN + Self::LEAF_LEN;
    const LEAF_MASK: u16 = (1 << H_PRIME) - 1;

    fn step<S: Sha256>(
        state: &mut State,
        pk: &[u8; PK_LEN],
        sig: &[u8],
        m_prime: &[&[u8]; 4],
    ) -> bool {
        if state.stage >= Self::STAGES {
            return false;
        }
        let pk_seed = &pk[..N];
        if state.stage == 0 {
            let digest = h_msg::<S>(&sig[..N], pk, m_prime, Self::M_LEN);
            // Each field starts at a byte boundary (Algorithm 20).
            let (md, indices) = digest[..Self::M_LEN].split_at(Self::MD_LEN);
            let (tree, leaf) = indices.split_at(Self::TREE_LEN);
            let mut t = [0u8; 8];
            t[8 - Self::TREE_LEN..].copy_from_slice(tree);
            state.idx_tree = u64::from_be_bytes(t) & ((1u64 << Self::TREE_BITS) - 1);
            let mut l = [0u8; 2];
            l[2 - Self::LEAF_LEN..].copy_from_slice(leaf);
            state.idx_leaf = u16::from_be_bytes(l) & Self::LEAF_MASK;

            let sig_fors = &sig[N..N + Self::FORS_SIG_LEN];
            state.node =
                fors_pk_from_sig::<S, A, K>(sig_fors, md, pk_seed, state.idx_tree, state.idx_leaf);
        } else {
            let layer = (state.stage - 1) as usize;
            let off = N + Self::FORS_SIG_LEN + layer * Self::XMSS_SIG_LEN;
            let sig_xmss = &sig[off..off + Self::XMSS_SIG_LEN];
            state.node = xmss_pk_from_sig::<S, H_PRIME>(
                sig_xmss,
                &state.node,
                pk_seed,
                layer as u8,
                state.idx_tree,
                state.idx_leaf as u32,
            );
            // Move up one layer of the hypertree.
            state.idx_leaf = state.idx_tree as u16 & Self::LEAF_MASK;
            state.idx_tree >>= H_PRIME;
        }
        state.stage += 1;
        true
    }
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

/// `slh_verify_internal` (FIPS 205 Algorithm 20) in one call.
pub fn verify_internal<S: Sha256>(
    pk: &[u8; PK_LEN],
    sig: &[u8; SIG_LEN],
    m_prime: &[&[u8]; 4],
) -> bool {
    let mut st = State::new();
    while st.step::<S>(pk, sig, m_prime) {}
    st.accepted(pk)
}

/// `slh_verify` (FIPS 205 Algorithm 24), pure (not pre-hashed) with context.
/// Returns `false` for a context longer than 255 bytes.
pub fn verify<S: Sha256>(pk: &[u8; PK_LEN], sig: &[u8; SIG_LEN], msg: &[u8], ctx: &[u8]) -> bool {
    if ctx.len() > 255 {
        return false;
    }
    let header = [0u8, ctx.len() as u8];
    verify_internal::<S>(pk, sig, &[&header, ctx, msg, &[]])
}

/// The two-byte header that `slh_verify` puts in front of `ctx || msg`.
pub fn pure_header(ctx_len: u8) -> [u8; 2] {
    [0, ctx_len]
}

/// H_msg for SHA2 category 1:
/// MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m).
/// 128s uses 30 bytes from block 0; 128f also needs two bytes from block 1.
fn h_msg<S: Sha256>(
    r: &[u8],
    pk: &[u8; PK_LEN],
    m: &[&[u8]; 4],
    m_len: usize,
) -> [u8; Fast::M_LEN] {
    let inner = S::hashv(&[r, &pk[..], m[0], m[1], m[2], m[3]]);
    let block = S::hashv(&[r, &pk[..N], &inner, &[0u8; 4]]);
    let mut out = [0u8; Fast::M_LEN];
    out[..32].copy_from_slice(&block);
    if m_len > 32 {
        let next = S::hashv(&[r, &pk[..N], &inner, &1u32.to_be_bytes()]);
        out[32..m_len].copy_from_slice(&next[..m_len - 32]);
    }
    out
}

/// `fors_pkFromSig` (FIPS 205 Algorithm 17).
fn fors_pk_from_sig<S: Sha256, const A: usize, const K: usize>(
    sig_fors: &[u8],
    md: &[u8],
    pk_seed: &[u8],
    idx_tree: u64,
    idx_leaf: u16,
) -> [u8; N] {
    let mut adrs = Adrs::new(0, idx_tree);
    adrs.set_type_and_clear(FORS_TREE);
    adrs.set_keypair(idx_leaf as u32);

    let mut roots = [[0u8; N]; K];
    // base_2b(md, a, k): read A-bit big-endian digits.
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut pos = 0usize;
    for (i, root) in roots.iter_mut().enumerate() {
        while bits < A as u32 {
            acc = (acc << 8) | md[pos] as u32;
            pos += 1;
            bits += 8;
        }
        bits -= A as u32;
        let idx = (acc >> bits) & ((1u32 << A) - 1);

        let off = i * (A + 1) * N;
        let sk = &sig_fors[off..off + N];
        let mut tree_index = ((i as u32) << A) + idx;
        adrs.set_word2(0);
        adrs.set_word3(tree_index);
        let mut node = thash::<S>(pk_seed, &adrs, sk, &[]);

        for j in 0..A {
            let a_off = off + N + j * N;
            let auth = &sig_fors[a_off..a_off + N];
            adrs.set_word2(j as u32 + 1);
            tree_index >>= 1;
            adrs.set_word3(tree_index);
            node = if (idx >> j) & 1 == 0 {
                thash::<S>(pk_seed, &adrs, &node, auth)
            } else {
                thash::<S>(pk_seed, &adrs, auth, &node)
            };
        }
        *root = node;
    }

    adrs.set_type_and_clear(FORS_ROOTS);
    adrs.set_keypair(idx_leaf as u32);
    thash::<S>(pk_seed, &adrs, roots.as_flattened(), &[])
}

/// `xmss_pkFromSig` (Algorithm 11) with `wots_pkFromSig` (Algorithm 8) inlined.
fn xmss_pk_from_sig<S: Sha256, const H_PRIME: usize>(
    sig_xmss: &[u8],
    msg: &[u8; N],
    pk_seed: &[u8],
    layer: u8,
    idx_tree: u64,
    idx_leaf: u32,
) -> [u8; N] {
    let mut adrs = Adrs::new(layer, idx_tree);
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_keypair(idx_leaf);

    // Message digits in base 16, then the checksum digits.
    let mut digits = [0u8; LEN];
    let mut csum: u32 = 0;
    for i in 0..N {
        digits[2 * i] = msg[i] >> 4;
        digits[2 * i + 1] = msg[i] & 0x0f;
    }
    for d in &digits[..LEN1] {
        csum += (W_MINUS_1 - *d) as u32;
    }
    // len2 * lg_w = 12 bits, left-aligned in 2 bytes.
    csum <<= 4;
    digits[32] = ((csum >> 12) & 0x0f) as u8;
    digits[33] = ((csum >> 8) & 0x0f) as u8;
    digits[34] = ((csum >> 4) & 0x0f) as u8;

    let mut tmp = [0u8; LEN * N];
    for i in 0..LEN {
        adrs.set_word2(i as u32);
        let mut x = [0u8; N];
        x.copy_from_slice(&sig_xmss[i * N..(i + 1) * N]);
        // chain(X, i = digit, s = w - 1 - digit)
        for j in digits[i]..W_MINUS_1 {
            adrs.set_word3(j as u32);
            x = thash::<S>(pk_seed, &adrs, &x, &[]);
        }
        tmp[i * N..(i + 1) * N].copy_from_slice(&x);
    }

    adrs.set_type_and_clear(WOTS_PK);
    adrs.set_keypair(idx_leaf);
    let mut node = thash::<S>(pk_seed, &adrs, &tmp, &[]);

    adrs.set_type_and_clear(TREE);
    let mut tree_index = idx_leaf;
    for k in 0..H_PRIME {
        let a_off = (LEN + k) * N;
        let auth = &sig_xmss[a_off..a_off + N];
        adrs.set_word2(k as u32 + 1);
        tree_index >>= 1;
        adrs.set_word3(tree_index);
        node = if (idx_leaf >> k) & 1 == 0 {
            thash::<S>(pk_seed, &adrs, &node, auth)
        } else {
            thash::<S>(pk_seed, &adrs, auth, &node)
        };
    }
    node
}

const _: () = assert!(SIG_LEN == 7856);
const _: () = assert!(STAGES == 8 && Small::M_LEN == 30);
const _: () = assert!(FAST_SIG_LEN == 17088);
const _: () = assert!(FAST_STAGES == 23 && Fast::M_LEN == 34);
