//! Runtime for programs compiled by `sustc`.
//!
//! A Sust program is a *vault*: an account that holds SOL and some state, and
//! a set of `guarded fn`s. A guarded function runs only after an
//! SLH-DSA-SHA2-128s signature (FIPS 205) over exactly that call has been
//! verified on chain.
//!
//! A 7,856-byte signature does not fit in a 1,232-byte transaction, so a call
//! is a short sequence of transactions around a *session* account:
//!
//!   OpenSession   fix the call (hash of function and arguments) and the nonce
//!   Write (xN)    upload the signature in order
//!   Verify (xN)   run the resumable verifier, one or more stages at a time
//!   Execute       if the signature verified: nonce += 1, run the function,
//!                 close the session
//!
//! What the signature covers (see [`call_message`]): this program's id, the
//! vault, the vault's nonce, the function and every argument. It is useless
//! for any other program, vault, function or arguments, or a second time.
//!
//! Accounts
//!   vault     PDA ["vault", sha256(pq_pk || hybrid || ed25519_pk)]: the
//!             configuration, the nonce, then the program's `state`. The
//!             address commits to the whole configuration, so nobody can
//!             create "your" vault with other keys.
//!   treasury  PDA ["treasury", vault], owned by the System program, holds SOL.
//!   session   PDA ["session", vault, authority]: the signature and the
//!             verifier's progress. Only `authority` may write to it.

pub use solana_program;
pub use solana_program::{entrypoint::ProgramResult, pubkey::Pubkey};

use solana_program::{
    account_info::{next_account_info, AccountInfo},
    clock::Clock,
    hash::hashv,
    instruction::{AccountMeta, Instruction},
    msg,
    program::invoke_signed,
    program_error::ProgramError,
    rent::Rent,
    sysvar::Sysvar,
};
use solana_system_interface::{instruction as system_instruction, program as system_program};
use sust_slh::{State, PK_LEN, SIG_LEN, STAGES};

mod accounts;
pub mod v2;

/// Domain tag hashed into every message.
pub const DOMAIN: &[u8] = b"SUST-V1/call";
/// SLH-DSA context string (FIPS 205 section 10.2).
pub const SLH_CONTEXT: &[u8] = b"sust-v1";

/// The SPL Token program. Token-2022 accounts are not accepted.
pub const TOKEN_PROGRAM: Pubkey = solana_program::pubkey!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
/// An SPL Token account: mint (32), owner (32), amount (u64 LE), ...
const TOKEN_ACCOUNT_LEN: usize = 165;
const TOKEN_AMOUNT_OFFSET: usize = 64;

// Instruction tags.
pub const IX_INIT_VAULT: u8 = 0;
pub const IX_OPEN_SESSION: u8 = 1;
pub const IX_WRITE: u8 = 2;
pub const IX_VERIFY: u8 = 3;
pub const IX_EXECUTE: u8 = 4;
pub const IX_CLOSE_SESSION: u8 = 5;

// Vault account layout. The program's state follows the header.
pub const VAULT_TAG: u8 = 1;
pub const VAULT_HEADER: usize = 76;
const V_TAG: usize = 0;
const V_BUMP: usize = 1;
const V_TREASURY_BUMP: usize = 2;
const V_HYBRID: usize = 3;
const V_PQ_PK: usize = 4; // 32 bytes
const V_ED_PK: usize = 36; // 32 bytes
const V_NONCE: usize = 68; // u64 LE

// Session account layout. The signature follows the header.
pub const SESSION_TAG: u8 = 2;
pub const SESSION_HEADER: usize = 168;
pub const SESSION_LEN: usize = SESSION_HEADER + SIG_LEN;
const S_TAG: usize = 0;
const S_STATUS: usize = 1;
const S_BUMP: usize = 2;
const S_STAGE: usize = 3;
const S_AUTHORITY: usize = 4; // 32
const S_VAULT: usize = 36; // 32
const S_NONCE: usize = 68; // u64 LE
const S_CALL_HASH: usize = 76; // 32
const S_MESSAGE: usize = 108; // 32
const S_WRITTEN: usize = 140; // u16 LE
const S_NODE: usize = 142; // 16
const S_IDX_TREE: usize = 158; // u64 LE
const S_IDX_LEAF: usize = 166; // u16 LE

pub const STATUS_FILLING: u8 = 1;
pub const STATUS_VERIFYING: u8 = 2;
pub const STATUS_VERIFIED: u8 = 3;
pub const STATUS_FAILED: u8 = 4;
pub const STATUS_CONSUMED: u8 = 5;

/// Custom error codes (`ProgramError::Custom`).
#[repr(u32)]
#[derive(Clone, Copy, Debug)]
pub enum SustError {
    BadInstruction = 0x5300,
    NotSigner = 0x5301,
    WrongOwner = 0x5302,
    WrongAccountType = 0x5303,
    WrongAddress = 0x5304,
    WrongAuthority = 0x5305,
    WrongStatus = 0x5306,
    WrongVault = 0x5307,
    OutOfOrderWrite = 0x5308,
    SignatureTooLong = 0x5309,
    StaleNonce = 0x530a,
    WrongCall = 0x530b,
    HybridSignerMissing = 0x530c,
    BadConfig = 0x530d,
    Overflow = 0x530e,
    DivideByZero = 0x530f,
    BadArguments = 0x5310,
    MissingAccount = 0x5311,
    NotTokenAccount = 0x5312,
    SessionExpired = 0x5313,
    WrongDomain = 0x5314,
    RecoveryPending = 0x5315,
    RecoveryNotReady = 0x5316,
    StaleKey = 0x5317,
}

impl From<SustError> for ProgramError {
    fn from(e: SustError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

/// First error code of `require` statements: the n-th `require` of a program
/// fails with `REQUIRE_BASE + n`.
pub const REQUIRE_BASE: u32 = 0x5400;

/// Error for the n-th `require` of the program.
pub fn require_failed(n: u32) -> ProgramError {
    ProgramError::Custom(REQUIRE_BASE + n)
}

/// What `sustc` generates for a program.
pub struct Program {
    /// Bytes of `state` stored after the vault header.
    pub state_len: usize,
    /// Decodes the arguments and runs the function with this selector.
    pub call: fn(&mut Call, u8, &[u8]) -> ProgramResult,
}

/// Defines the program's entrypoint.
#[macro_export]
macro_rules! entrypoint {
    ($program:expr) => {
        $crate::solana_program::entrypoint!(__sust_entrypoint);
        fn __sust_entrypoint(
            program_id: &$crate::Pubkey,
            accounts: &[$crate::solana_program::account_info::AccountInfo],
            data: &[u8],
        ) -> $crate::ProgramResult {
            #[cfg(feature = "sust-v2")]
            {
                const GENESIS: [u8; 32] = include!("genesis.rs");
                $crate::v2::process(program_id, accounts, data, &$program, &GENESIS)
            }
            #[cfg(not(feature = "sust-v2"))]
            $crate::process(program_id, accounts, data, &$program)
        }
    };
}

/// SHA-256 through the `sol_sha256` syscall.
struct Syscall;
impl sust_slh::Sha256 for Syscall {
    #[inline]
    fn hashv(parts: &[&[u8]]) -> [u8; 32] {
        hashv(parts).to_bytes()
    }
}

/// Hash of a call: selector (1 byte) followed by the encoded arguments.
pub fn call_hash(call: &[u8]) -> [u8; 32] {
    hashv(&[call]).to_bytes()
}

/// The 32 bytes that the vault's owner signs to authorize one call.
pub fn call_message(program_id: &Pubkey, vault: &Pubkey, nonce: u64, call_hash: &[u8; 32]) -> [u8; 32] {
    hashv(&[
        DOMAIN,
        program_id.as_ref(),
        vault.as_ref(),
        &nonce.to_le_bytes(),
        call_hash,
    ])
    .to_bytes()
}

/// Seed that commits a vault address to its whole configuration.
pub fn config_hash(pq_pk: &[u8; PK_LEN], hybrid: bool, ed_pk: &[u8; 32]) -> [u8; 32] {
    hashv(&[pq_pk, &[hybrid as u8], ed_pk]).to_bytes()
}

fn rd_u64(d: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[off..off + 8]);
    u64::from_le_bytes(b)
}
fn rd_u16(d: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([d[off], d[off + 1]])
}
fn rd_key(d: &[u8], off: usize) -> Pubkey {
    let mut b = [0u8; 32];
    b.copy_from_slice(&d[off..off + 32]);
    Pubkey::new_from_array(b)
}

fn require_signer(a: &AccountInfo) -> ProgramResult {
    if a.is_signer {
        Ok(())
    } else {
        Err(SustError::NotSigner.into())
    }
}

/// The account is owned by this program, has the expected type and length.
fn require_ours(program_id: &Pubkey, a: &AccountInfo, tag: u8, len: usize) -> ProgramResult {
    if a.owner != program_id {
        return Err(SustError::WrongOwner.into());
    }
    let d = a.try_borrow_data()?;
    if d.len() != len || d[0] != tag {
        return Err(SustError::WrongAccountType.into());
    }
    Ok(())
}

/// Session checks shared by every instruction that touches one.
fn require_session(program_id: &Pubkey, session: &AccountInfo, authority: &AccountInfo) -> ProgramResult {
    require_signer(authority)?;
    require_ours(program_id, session, SESSION_TAG, SESSION_LEN)?;
    let d = session.try_borrow_data()?;
    if rd_key(&d, S_AUTHORITY) != *authority.key {
        return Err(SustError::WrongAuthority.into());
    }
    Ok(())
}

/// Entry point of every Sust program.
pub fn process(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8], program: &Program) -> ProgramResult {
    let (&tag, rest) = data.split_first().ok_or(SustError::BadInstruction)?;
    let vault_len = VAULT_HEADER + program.state_len;
    match tag {
        IX_INIT_VAULT => init_vault(program_id, accounts, rest, vault_len),
        IX_OPEN_SESSION => open_session(program_id, accounts, rest, vault_len),
        IX_WRITE => write(program_id, accounts, rest),
        IX_VERIFY => verify(program_id, accounts, rest, vault_len),
        IX_EXECUTE => execute(program_id, accounts, rest, program),
        IX_CLOSE_SESSION => close_session(program_id, accounts),
        _ => Err(SustError::BadInstruction.into()),
    }
}

/// data: pq_pk (32) || hybrid (1) || ed25519_pk (32)
/// accounts: payer (signer, writable), vault (writable), system program
/// The program's state starts as all zero bytes.
fn init_vault(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8], vault_len: usize) -> ProgramResult {
    if data.len() != PK_LEN + 1 + 32 {
        return Err(SustError::BadInstruction.into());
    }
    let it = &mut accounts.iter();
    let payer = next_account_info(it)?;
    let vault = next_account_info(it)?;
    let system = next_account_info(it)?;
    require_signer(payer)?;
    if *system.key != system_program::ID {
        return Err(SustError::WrongAddress.into());
    }

    let mut pq_pk = [0u8; PK_LEN];
    pq_pk.copy_from_slice(&data[..PK_LEN]);
    let hybrid = match data[PK_LEN] {
        0 => false,
        1 => true,
        _ => return Err(SustError::BadConfig.into()),
    };
    let mut ed_pk = [0u8; 32];
    ed_pk.copy_from_slice(&data[PK_LEN + 1..]);
    if !hybrid && ed_pk != [0u8; 32] {
        return Err(SustError::BadConfig.into());
    }

    let cfg = config_hash(&pq_pk, hybrid, &ed_pk);
    let (vault_key, bump) = Pubkey::find_program_address(&[b"vault", &cfg], program_id);
    if vault_key != *vault.key {
        return Err(SustError::WrongAddress.into());
    }
    let (_, treasury_bump) = Pubkey::find_program_address(&[b"treasury", vault_key.as_ref()], program_id);

    let rent = Rent::get()?.minimum_balance(vault_len);
    invoke_signed(
        &system_instruction::create_account(payer.key, vault.key, rent, vault_len as u64, program_id),
        &[payer.clone(), vault.clone(), system.clone()],
        &[&[b"vault", &cfg, &[bump]]],
    )?;

    let mut d = vault.try_borrow_mut_data()?;
    d[V_TAG] = VAULT_TAG;
    d[V_BUMP] = bump;
    d[V_TREASURY_BUMP] = treasury_bump;
    d[V_HYBRID] = hybrid as u8;
    d[V_PQ_PK..V_PQ_PK + 32].copy_from_slice(&pq_pk);
    d[V_ED_PK..V_ED_PK + 32].copy_from_slice(&ed_pk);
    d[V_NONCE..V_NONCE + 8].copy_from_slice(&0u64.to_le_bytes());
    Ok(())
}

/// data: call hash (32)
/// accounts: authority (signer, writable), session (writable), vault, system program
fn open_session(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8], vault_len: usize) -> ProgramResult {
    let call_hash: [u8; 32] = data.try_into().map_err(|_| SustError::BadInstruction)?;
    let it = &mut accounts.iter();
    let authority = next_account_info(it)?;
    let session = next_account_info(it)?;
    let vault = next_account_info(it)?;
    let system = next_account_info(it)?;
    require_signer(authority)?;
    require_ours(program_id, vault, VAULT_TAG, vault_len)?;
    if *system.key != system_program::ID {
        return Err(SustError::WrongAddress.into());
    }

    let nonce = rd_u64(&vault.try_borrow_data()?, V_NONCE);
    let seeds: [&[u8]; 3] = [b"session", vault.key.as_ref(), authority.key.as_ref()];
    let (session_key, bump) = Pubkey::find_program_address(&seeds, program_id);
    if session_key != *session.key {
        return Err(SustError::WrongAddress.into());
    }

    // Fails if the session already exists: close it first.
    let rent = Rent::get()?.minimum_balance(SESSION_LEN);
    invoke_signed(
        &system_instruction::create_account(authority.key, session.key, rent, SESSION_LEN as u64, program_id),
        &[authority.clone(), session.clone(), system.clone()],
        &[&[seeds[0], seeds[1], seeds[2], &[bump]]],
    )?;

    let message = call_message(program_id, vault.key, nonce, &call_hash);
    let mut d = session.try_borrow_mut_data()?;
    d[S_TAG] = SESSION_TAG;
    d[S_STATUS] = STATUS_FILLING;
    d[S_BUMP] = bump;
    d[S_STAGE] = 0;
    d[S_AUTHORITY..S_AUTHORITY + 32].copy_from_slice(authority.key.as_ref());
    d[S_VAULT..S_VAULT + 32].copy_from_slice(vault.key.as_ref());
    d[S_NONCE..S_NONCE + 8].copy_from_slice(&nonce.to_le_bytes());
    d[S_CALL_HASH..S_CALL_HASH + 32].copy_from_slice(&call_hash);
    d[S_MESSAGE..S_MESSAGE + 32].copy_from_slice(&message);
    d[S_WRITTEN..S_WRITTEN + 2].copy_from_slice(&0u16.to_le_bytes());
    Ok(())
}

/// data: offset (u16 LE) || bytes
/// accounts: authority (signer), session (writable)
/// Bytes must arrive in order: `offset` has to equal the number already written.
fn write(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() < 3 {
        return Err(SustError::BadInstruction.into());
    }
    let it = &mut accounts.iter();
    let authority = next_account_info(it)?;
    let session = next_account_info(it)?;
    require_session(program_id, session, authority)?;

    let mut d = session.try_borrow_mut_data()?;
    append_chunk(&mut d, SESSION_HEADER, data)
}

fn append_chunk(d: &mut [u8], header: usize, data: &[u8]) -> ProgramResult {
    append_signature(d, header, SIG_LEN, data)
}

fn append_signature(d: &mut [u8], header: usize, length: usize, data: &[u8]) -> ProgramResult {
    if data.len() < 3 { return Err(SustError::BadInstruction.into()); }
    let offset = rd_u16(data, 0) as usize;
    let chunk = &data[2..];
    if d[S_STATUS] != STATUS_FILLING {
        return Err(SustError::WrongStatus.into());
    }
    let written = rd_u16(&d, S_WRITTEN) as usize;
    if offset != written {
        return Err(SustError::OutOfOrderWrite.into());
    }
    let end = written.checked_add(chunk.len()).ok_or(SustError::Overflow)?;
    if end > length || end > d.len() - header {
        return Err(SustError::SignatureTooLong.into());
    }
    d[header + written..header + end].copy_from_slice(chunk);
    d[S_WRITTEN..S_WRITTEN + 2].copy_from_slice(&(end as u16).to_le_bytes());
    if end == length {
        d[S_STATUS] = STATUS_VERIFYING;
        d[S_STAGE] = 0;
    }
    Ok(())
}

/// data: max_stages (u8, at least 1)
/// accounts: authority (signer), session (writable), vault
/// Runs up to `max_stages` of the verifier and stores its progress.
fn verify(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8], vault_len: usize) -> ProgramResult {
    let max_stages = match data {
        [n] if *n >= 1 => *n,
        _ => return Err(SustError::BadInstruction.into()),
    };
    let it = &mut accounts.iter();
    let authority = next_account_info(it)?;
    let session = next_account_info(it)?;
    let vault = next_account_info(it)?;
    require_session(program_id, session, authority)?;
    require_ours(program_id, vault, VAULT_TAG, vault_len)?;

    let mut d = session.try_borrow_mut_data()?;
    if rd_key(&d, S_VAULT) != *vault.key {
        return Err(SustError::WrongVault.into());
    }
    if d[S_STATUS] != STATUS_VERIFYING {
        return Err(SustError::WrongStatus.into());
    }

    let mut pk = [0u8; PK_LEN];
    pk.copy_from_slice(&vault.try_borrow_data()?[V_PQ_PK..V_PQ_PK + PK_LEN]);

    verify_chunks(&mut d, SESSION_HEADER, &pk, max_stages, SLH_CONTEXT)
}

fn verify_chunks(d: &mut [u8], header_len: usize, pk: &[u8; PK_LEN], max_stages: u8, context: &[u8]) -> ProgramResult {
    verify_suite::<false>(d, header_len, pk, max_stages, context)
}

fn verify_suite<const FAST: bool>(d: &mut [u8], header_len: usize, pk: &[u8; PK_LEN], max_stages: u8, context: &[u8]) -> ProgramResult {
    let (header, sig) = d.split_at_mut(header_len);

    let mut st = State::new();
    st.stage = header[S_STAGE];
    st.node.copy_from_slice(&header[S_NODE..S_NODE + 16]);
    st.idx_tree = rd_u64(header, S_IDX_TREE);
    st.idx_leaf = rd_u16(header, S_IDX_LEAF);

    let mut message = [0u8; 32];
    message.copy_from_slice(&header[S_MESSAGE..S_MESSAGE + 32]);
    let prefix = sust_slh::pure_header(context.len() as u8);
    let m_prime: [&[u8]; 4] = [&prefix, context, &message, &[]];

    let (stages, accepted) = if FAST {
        let sig = (&*sig).try_into().map_err(|_| SustError::WrongAccountType)?;
        for _ in 0..max_stages {
            if !st.step_fast::<Syscall>(pk, sig, &m_prime) { break; }
        }
        (sust_slh::FAST_STAGES, st.accepted_fast(pk))
    } else {
        let sig = (&*sig).try_into().map_err(|_| SustError::WrongAccountType)?;
        for _ in 0..max_stages {
            if !st.step::<Syscall>(pk, sig, &m_prime) { break; }
        }
        (STAGES, st.accepted(pk))
    };

    header[S_STAGE] = st.stage;
    header[S_NODE..S_NODE + 16].copy_from_slice(&st.node);
    header[S_IDX_TREE..S_IDX_TREE + 8].copy_from_slice(&st.idx_tree.to_le_bytes());
    header[S_IDX_LEAF..S_IDX_LEAF + 2].copy_from_slice(&st.idx_leaf.to_le_bytes());
    if st.stage >= stages {
        header[S_STATUS] = if accepted { STATUS_VERIFIED } else { STATUS_FAILED };
        msg!("sust: verification finished, status {}", header[S_STATUS]);
    }
    Ok(())
}

/// data: selector (1) || encoded arguments
/// accounts: authority (signer, writable), session (writable), vault (writable),
///           treasury (writable), system program, then every account the
///           function pays, and the ed25519 signer of a hybrid vault.
fn execute(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8], program: &Program) -> ProgramResult {
    let (&selector, args) = data.split_first().ok_or(SustError::BadInstruction)?;
    let it = &mut accounts.iter();
    let authority = next_account_info(it)?;
    let session = next_account_info(it)?;
    let vault = next_account_info(it)?;
    let treasury = next_account_info(it)?;
    let system = next_account_info(it)?;
    let rest = it.as_slice();

    require_session(program_id, session, authority)?;
    require_ours(program_id, vault, VAULT_TAG, VAULT_HEADER + program.state_len)?;
    if *system.key != system_program::ID {
        return Err(SustError::WrongAddress.into());
    }

    let treasury_bump;
    {
        let mut s = session.try_borrow_mut_data()?;
        let mut v = vault.try_borrow_mut_data()?;
        if rd_key(&s, S_VAULT) != *vault.key {
            return Err(SustError::WrongVault.into());
        }
        if s[S_STATUS] != STATUS_VERIFIED {
            return Err(SustError::WrongStatus.into());
        }
        // The verified signature is for the vault's current nonce ...
        let nonce = rd_u64(&v, V_NONCE);
        if rd_u64(&s, S_NONCE) != nonce {
            return Err(SustError::StaleNonce.into());
        }
        // ... and for exactly this function and these arguments.
        if s[S_CALL_HASH..S_CALL_HASH + 32] != call_hash(data) {
            return Err(SustError::WrongCall.into());
        }
        if v[V_HYBRID] == 1 {
            // Hybrid vault: the ed25519 key must also have signed this transaction.
            // (`authority` was already checked to be a signer.)
            let ed = rd_key(&v, V_ED_PK);
            let signed = *authority.key == ed || rest.iter().any(|a| a.is_signer && *a.key == ed);
            if !signed {
                return Err(SustError::HybridSignerMissing.into());
            }
        }
        // The nonce moves before the function runs, so the signature can
        // never authorize a second call.
        let next = nonce.checked_add(1).ok_or(SustError::Overflow)?;
        v[V_NONCE..V_NONCE + 8].copy_from_slice(&next.to_le_bytes());
        s[S_STATUS] = STATUS_CONSUMED;
        treasury_bump = v[V_TREASURY_BUMP];
    }

    let seeds: [&[u8]; 3] = [b"treasury", vault.key.as_ref(), &[treasury_bump]];
    let expected = Pubkey::create_program_address(&seeds, program_id).map_err(|_| SustError::WrongAddress)?;
    if expected != *treasury.key {
        return Err(SustError::WrongAddress.into());
    }

    let mut call = Call { vault, treasury, system, rest, treasury_bump };
    (program.call)(&mut call, selector, args)?;

    close_account(session, authority)
}

/// accounts: authority (signer, writable), session (writable)
/// Abandons a session in any state and returns its rent.
fn close_session(program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let it = &mut accounts.iter();
    let authority = next_account_info(it)?;
    let session = next_account_info(it)?;
    require_session(program_id, session, authority)?;
    close_account(session, authority)
}

fn close_account(account: &AccountInfo, to: &AccountInfo) -> ProgramResult {
    let lamports = account.lamports();
    let total = to.lamports().checked_add(lamports).ok_or(SustError::Overflow)?;
    **to.try_borrow_mut_lamports()? = total;
    **account.try_borrow_mut_lamports()? = 0;
    account.assign(&system_program::ID);
    account.resize(0)
}

/// What a running guarded function can reach. Generated code uses only this.
pub struct Call<'a, 'info> {
    vault: &'a AccountInfo<'info>,
    treasury: &'a AccountInfo<'info>,
    system: &'a AccountInfo<'info>,
    rest: &'a [AccountInfo<'info>],
    treasury_bump: u8,
}

impl<'a, 'info> Call<'a, 'info> {
    /// `transfer(to, amount)`: pay from the treasury. The account `to` must
    /// be among the transaction's accounts.
    pub fn transfer(&mut self, to: &Pubkey, lamports: u64) -> ProgramResult {
        let dest = self
            .rest
            .iter()
            .find(|a| a.key == to)
            .ok_or(SustError::MissingAccount)?;
        let seeds: [&[u8]; 3] = [b"treasury", self.vault.key.as_ref(), &[self.treasury_bump]];
        invoke_signed(
            &system_instruction::transfer(self.treasury.key, dest.key, lamports),
            &[self.treasury.clone(), dest.clone(), self.system.clone()],
            &[&seeds],
        )
    }

    /// An account the transaction lists after the fixed ones.
    fn listed(&self, key: &Pubkey) -> Result<&'a AccountInfo<'info>, ProgramError> {
        self.rest.iter().find(|a| a.key == key).ok_or(SustError::MissingAccount.into())
    }

    /// An SPL Token account among the listed ones.
    fn token_account(&self, key: &Pubkey) -> Result<&'a AccountInfo<'info>, ProgramError> {
        let a = self.listed(key)?;
        if *a.owner != TOKEN_PROGRAM || a.data_len() != TOKEN_ACCOUNT_LEN {
            return Err(SustError::NotTokenAccount.into());
        }
        Ok(a)
    }

    /// `transfer_token(from, to, amount)`: move SPL tokens out of a token
    /// account whose owner is the treasury. `from`, `to` and the SPL Token
    /// program must be among the transaction's accounts. The Token program
    /// itself refuses the transfer if the treasury does not own `from`, if
    /// the mints differ or if `from` holds less than `amount`.
    pub fn transfer_token(&mut self, from: &Pubkey, to: &Pubkey, amount: u64) -> ProgramResult {
        let source = self.token_account(from)?;
        let dest = self.token_account(to)?;
        let program = self.listed(&TOKEN_PROGRAM)?;
        let mut data = [0u8; 9];
        data[0] = 3; // spl_token::instruction::TokenInstruction::Transfer
        data[1..].copy_from_slice(&amount.to_le_bytes());
        let ix = Instruction {
            program_id: TOKEN_PROGRAM,
            accounts: vec![
                AccountMeta::new(*source.key, false),
                AccountMeta::new(*dest.key, false),
                AccountMeta::new_readonly(*self.treasury.key, true),
            ],
            data: data.to_vec(),
        };
        let seeds: [&[u8]; 3] = [b"treasury", self.vault.key.as_ref(), &[self.treasury_bump]];
        invoke_signed(
            &ix,
            &[source.clone(), dest.clone(), self.treasury.clone(), program.clone()],
            &[&seeds],
        )
    }

    /// `token_balance(account)`: the amount held by an SPL Token account.
    pub fn token_balance(&self, account: &Pubkey) -> Result<u64, ProgramError> {
        let a = self.token_account(account)?;
        let d = a.try_borrow_data()?;
        Ok(rd_u64(&d, TOKEN_AMOUNT_OFFSET))
    }

    /// `now()`: the cluster's Unix time in seconds.
    pub fn now(&self) -> Result<u64, ProgramError> {
        Ok(Clock::get()?.unix_timestamp.max(0) as u64)
    }

    /// `balance()`: lamports in the treasury.
    pub fn balance(&self) -> u64 {
        self.treasury.lamports()
    }

    pub fn get_u64(&self, off: usize) -> Result<u64, ProgramError> {
        Ok(rd_u64(&self.vault.try_borrow_data()?, VAULT_HEADER + off))
    }
    pub fn set_u64(&mut self, off: usize, v: u64) -> ProgramResult {
        let o = VAULT_HEADER + off;
        self.vault.try_borrow_mut_data()?[o..o + 8].copy_from_slice(&v.to_le_bytes());
        Ok(())
    }
    pub fn get_bool(&self, off: usize) -> Result<bool, ProgramError> {
        Ok(self.vault.try_borrow_data()?[VAULT_HEADER + off] != 0)
    }
    pub fn set_bool(&mut self, off: usize, v: bool) -> ProgramResult {
        self.vault.try_borrow_mut_data()?[VAULT_HEADER + off] = v as u8;
        Ok(())
    }
    pub fn get_address(&self, off: usize) -> Result<Pubkey, ProgramError> {
        Ok(rd_key(&self.vault.try_borrow_data()?, VAULT_HEADER + off))
    }
    pub fn set_address(&mut self, off: usize, v: Pubkey) -> ProgramResult {
        let o = VAULT_HEADER + off;
        self.vault.try_borrow_mut_data()?[o..o + 32].copy_from_slice(v.as_ref());
        Ok(())
    }
}

/// Reads a function's arguments in their canonical encoding:
/// u64 as 8 bytes little-endian, bool as one byte 0 or 1, address as 32 bytes.
pub struct Args<'a>(&'a [u8]);

impl<'a> Args<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Args(bytes)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], ProgramError> {
        if self.0.len() < n {
            return Err(SustError::BadArguments.into());
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    pub fn u64(&mut self) -> Result<u64, ProgramError> {
        Ok(rd_u64(self.take(8)?, 0))
    }
    pub fn bool(&mut self) -> Result<bool, ProgramError> {
        match self.take(1)?[0] {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(SustError::BadArguments.into()),
        }
    }
    pub fn address(&mut self) -> Result<Pubkey, ProgramError> {
        Ok(rd_key(self.take(32)?, 0))
    }
    /// No bytes may be left over.
    pub fn finish(self) -> ProgramResult {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(SustError::BadArguments.into())
        }
    }
}

// Arithmetic of the language: every operation is checked.
pub fn add(a: u64, b: u64) -> Result<u64, ProgramError> {
    a.checked_add(b).ok_or(SustError::Overflow.into())
}
pub fn sub(a: u64, b: u64) -> Result<u64, ProgramError> {
    a.checked_sub(b).ok_or(SustError::Overflow.into())
}
pub fn mul(a: u64, b: u64) -> Result<u64, ProgramError> {
    a.checked_mul(b).ok_or(SustError::Overflow.into())
}
pub fn div(a: u64, b: u64) -> Result<u64, ProgramError> {
    a.checked_div(b).ok_or(SustError::DivideByZero.into())
}
pub fn rem(a: u64, b: u64) -> Result<u64, ProgramError> {
    a.checked_rem(b).ok_or(SustError::DivideByZero.into())
}
