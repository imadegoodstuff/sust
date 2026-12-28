//! Cluster-pinned protocol. Only V2 tags are dispatched by a V2 build.
//! The deployment must pin the genesis hash obtained from the target cluster.
//! Account offsets for user state are unchanged; the policy follows user state.
use super::*;
use sust_slh::{FAST_SIG_LEN, FAST_STAGES};

pub const DOMAIN_V2: &[u8] = b"SUST-V2/call";
pub const CONTEXT: &[u8] = b"sust-v2";
pub const TTL: u64 = 1200;
pub const MIN_DELAY: u64 = 150;
pub const MAX_DELAY: u64 = 10_000_000;
const VAULT: u8 = 3;
const SESSION: u8 = 4;
const FAST_SESSION: u8 = 5;
// Legacy 0/1 values are unchanged. Never use the signature itself to pick a verifier.
const HYBRID: u8 = 1;
const OP_FAST: u8 = 2;
const RECOVERY_FAST: u8 = 4;
const POLICY_MASK: u8 = HYBRID | OP_FAST | RECOVERY_FAST;
pub const TRAILER: usize = 248;
const VERSION: usize = 32;
const OPERATOR: usize = 40;
const RECOVERY: usize = 72;
const DELAY: usize = 104;
const PENDING: usize = 112;
const NEXT: usize = 120;
const RECOVERY_PQ: usize = 216;
const EXPIRY: usize = 168;
const KEY_VERSION: usize = 176;
const PURPOSE: usize = 184;
pub const HEADER: usize = 185;
const NORMAL: u8 = 0;
const ROTATE: u8 = 1;
const CANCEL: u8 = 2;
const PROPOSE: u8 = 3;
const MIGRATE: u8 = 4;

fn put(d: &mut [u8], off: usize, n: u64) {
    d[off..off + 8].copy_from_slice(&n.to_le_bytes());
}

fn advance(d: &mut [u8], off: usize) -> ProgramResult {
    let n = rd_u64(d, off).checked_add(1).ok_or(SustError::Overflow)?;
    put(d, off, n);
    Ok(())
}

fn expiry_ok(now: u64, end: u64) -> bool {
    end > now && end - now <= TTL
}

fn algorithm(policy: u8, purpose: u8) -> u8 {
    if purpose == PROPOSE {
        if policy & RECOVERY_FAST != 0 { 6 } else { 3 }
    } else {
        let base = if policy & OP_FAST != 0 { 4 } else { 1 };
        base + (policy & HYBRID)
    }
}

fn session_kind(id: &Pubkey, session: &AccountInfo) -> Result<bool, ProgramError> {
    if session.owner != id { return Err(SustError::WrongOwner.into()); }
    let d = session.try_borrow_data()?;
    match d.first() {
        Some(&SESSION) if d.len() == HEADER + SIG_LEN => Ok(false),
        Some(&FAST_SESSION) if d.len() == HEADER + SIG_LEN || d.len() == HEADER + FAST_SIG_LEN => Ok(true),
        _ => Err(SustError::WrongAccountType.into()),
    }
}

pub struct Domain<'a> {
    pub genesis: &'a [u8; 32],
    pub program_id: &'a Pubkey,
    pub vault: &'a Pubkey,
    pub version: u64,
    pub nonce: u64,
    pub expiry: u64,
    pub purpose: u8,
    pub algorithm: u8,
}

impl Domain<'_> {
    pub fn message(&self, hash: &[u8; 32]) -> [u8; 32] {
        hashv(&[
            DOMAIN_V2, &[2, self.algorithm], self.genesis, self.program_id.as_ref(),
            self.vault.as_ref(), &self.version.to_le_bytes(), &self.nonce.to_le_bytes(),
            &self.expiry.to_le_bytes(), &[self.purpose], hash,
        ]).to_bytes()
    }
}

struct Deployment<'a> {
    id: &'a Pubkey,
    genesis: &'a [u8; 32],
    state_end: usize,
}

impl Deployment<'_> {
    fn vault(&self, vault: &AccountInfo) -> ProgramResult {
        require_ours(self.id, vault, VAULT, self.state_end + TRAILER)?;
        let data = vault.try_borrow_data()?;
        if data[V_HYBRID] & !POLICY_MASK != 0 { return Err(SustError::BadConfig.into()); }
        if &data[self.state_end..self.state_end + 32] != self.genesis {
            return Err(SustError::WrongDomain.into());
        }
        Ok(())
    }

    fn init(&self, accounts: &[AccountInfo], config: &[u8]) -> ProgramResult {
        let [payer, vault, system] = accounts else { return Err(SustError::BadInstruction.into()) };
        require_signer(payer)?;
        if config.len() != 169 || system.key != &system_program::ID {
            return Err(SustError::BadInstruction.into());
        }
        let policy = config[32];
        if policy & !POLICY_MASK != 0 { return Err(SustError::BadConfig.into()); }
        let operator = rd_key(config, 65);
        let recovery = rd_key(config, 97);
        let recovery_pq = &config[129..161];
        let delay = rd_u64(config, 161);
        if !(MIN_DELAY..=MAX_DELAY).contains(&delay) || recovery == Pubkey::default()
            || recovery_pq == [0; 32] || !recovery.is_on_curve()
        {
            return Err(SustError::BadConfig.into());
        }
        valid_keys(policy & HYBRID, &config[..32], operator, rd_key(config, 33), recovery, recovery_pq)?;
        let digest = hashv(&[self.genesis, config]).to_bytes();
        let (expected, bump) = Pubkey::find_program_address(&[b"vault-v2", &digest], self.id);
        if expected != *vault.key { return Err(SustError::WrongAddress.into()); }
        let (_, treasury_bump) = Pubkey::find_program_address(&[b"treasury", vault.key.as_ref()], self.id);
        let size = self.state_end + TRAILER;
        let rent = Rent::get()?.minimum_balance(size);
        invoke_signed(
            &system_instruction::create_account(payer.key, vault.key, rent, size as u64, self.id),
            &[payer.clone(), vault.clone(), system.clone()],
            &[&[b"vault-v2", &digest, &[bump]]],
        )?;
        let mut d = vault.try_borrow_mut_data()?;
        d[..4].copy_from_slice(&[VAULT, bump, treasury_bump, policy]);
        d[V_PQ_PK..V_ED_PK].copy_from_slice(&config[..32]);
        d[V_ED_PK..V_NONCE].copy_from_slice(&config[33..65]);
        let t = &mut d[self.state_end..];
        t[..32].copy_from_slice(self.genesis);
        t[OPERATOR..DELAY].copy_from_slice(&config[65..129]);
        put(t, DELAY, delay);
        t[RECOVERY_PQ..].copy_from_slice(recovery_pq);
        Ok(())
    }

    fn open(&self, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
        let [authority, session, vault, system] = accounts else { return Err(SustError::BadInstruction.into()) };
        if data.len() != 41 || data[0] > MIGRATE || system.key != &system_program::ID {
            return Err(SustError::BadInstruction.into());
        }
        require_signer(authority)?;
        self.vault(vault)?;
        let expiry = rd_u64(data, 1);
        if !expiry_ok(Clock::get()?.slot, expiry) { return Err(SustError::SessionExpired.into()); }
        let hash: &[u8; 32] = data[9..].try_into().map_err(|_| SustError::BadInstruction)?;
        let purpose = data[0];
        let v = vault.try_borrow_data()?;
        let t = &v[self.state_end..];
        require_role(t, authority.key, purpose)?;
        let domain = Domain {
            genesis: self.genesis, program_id: self.id, vault: vault.key,
            nonce: rd_u64(&v, V_NONCE), version: rd_u64(t, VERSION), expiry,
            purpose, algorithm: algorithm(v[V_HYBRID], purpose),
        };
        drop(v);
        // One live session PDA per role. No untrusted third party can squat on
        // the operator's or recovery signer's slot by opening a new session.
        let seeds: [&[u8]; 3] = [b"session", vault.key.as_ref(), authority.key.as_ref()];
        let (expected, bump) = Pubkey::find_program_address(&seeds, self.id);
        if expected != *session.key { return Err(SustError::WrongAddress.into()); }
        // A 128f session exceeds Solana's 10 KiB growth limit. Fund the final
        // allocation now, then resize by 9,232 bytes during a later upload.
        let fast = domain.algorithm >= 4;
        let rent_size = HEADER + if fast { FAST_SIG_LEN } else { SIG_LEN };
        let size = HEADER + SIG_LEN;
        invoke_signed(
            &system_instruction::create_account(authority.key, session.key, Rent::get()?.minimum_balance(rent_size), size as u64, self.id),
            &[authority.clone(), session.clone(), system.clone()],
            &[&[seeds[0], seeds[1], seeds[2], &[bump]]],
        )?;
        let mut d = session.try_borrow_mut_data()?;
        d[..4].copy_from_slice(&[if fast { FAST_SESSION } else { SESSION }, STATUS_FILLING, bump, 0]);
        d[S_AUTHORITY..S_VAULT].copy_from_slice(authority.key.as_ref());
        d[S_VAULT..S_NONCE].copy_from_slice(vault.key.as_ref());
        put(&mut d, S_NONCE, domain.nonce);
        d[S_CALL_HASH..S_MESSAGE].copy_from_slice(hash);
        d[S_MESSAGE..S_WRITTEN].copy_from_slice(&domain.message(hash));
        put(&mut d, EXPIRY, expiry);
        put(&mut d, KEY_VERSION, domain.version);
        d[PURPOSE] = purpose;
        Ok(())
    }

    fn active(&self, authority: &AccountInfo, session: &AccountInfo) -> Result<bool, ProgramError> {
        require_signer(authority)?;
        let fast = session_kind(self.id, session)?;
        let d = session.try_borrow_data()?;
        if rd_key(&d, S_AUTHORITY) != *authority.key { return Err(SustError::WrongAuthority.into()); }
        if Clock::get()?.slot >= rd_u64(&d, EXPIRY) { return Err(SustError::SessionExpired.into()); }
        Ok(fast)
    }

    fn write(&self, authority: &AccountInfo, session: &AccountInfo, data: &[u8]) -> ProgramResult {
        let fast = self.active(authority, session)?;
        if data.len() < 3 { return Err(SustError::BadInstruction.into()); }
        let length = if fast { FAST_SIG_LEN } else { SIG_LEN };
        let end = usize::from(rd_u16(data, 0)) + data.len() - 2;
        if fast && end > SIG_LEN && session.data_len() == HEADER + SIG_LEN {
            session.resize(HEADER + FAST_SIG_LEN)?;
        }
        append_signature(&mut session.try_borrow_mut_data()?, HEADER, length, data)
    }

    fn current(&self, s: &[u8], v: &[u8], vault: &Pubkey) -> ProgramResult {
        let t = &v[self.state_end..];
        if rd_key(s, S_VAULT) != *vault { return Err(SustError::WrongVault.into()); }
        if rd_u64(s, KEY_VERSION) != rd_u64(t, VERSION) { return Err(SustError::StaleKey.into()); }
        if rd_u64(s, S_NONCE) != rd_u64(v, V_NONCE) { return Err(SustError::StaleNonce.into()); }
        if (algorithm(v[V_HYBRID], s[PURPOSE]) >= 4) != (s[S_TAG] == FAST_SESSION) {
            return Err(SustError::WrongDomain.into());
        }
        require_role(t, &rd_key(s, S_AUTHORITY), s[PURPOSE])
    }

    fn verify(&self, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
        let ([authority, session, vault], [steps]) = (accounts, data) else { return Err(SustError::BadInstruction.into()) };
        let fast = self.active(authority, session)?;
        let (stages, length) = if fast { (FAST_STAGES, FAST_SIG_LEN) } else { (STAGES, SIG_LEN) };
        if *steps == 0 || *steps > stages { return Err(SustError::BadInstruction.into()); }
        self.vault(vault)?;
        let mut d = session.try_borrow_mut_data()?;
        let v = vault.try_borrow_data()?;
        self.current(&d, &v, vault.key)?;
        if d[S_STATUS] != STATUS_VERIFYING || d[S_STAGE] >= stages || rd_u16(&d, S_WRITTEN) as usize != length {
            return Err(SustError::WrongStatus.into());
        }
        let off = if d[PURPOSE] == PROPOSE { self.state_end + RECOVERY_PQ } else { V_PQ_PK };
        let pk = v[off..off + 32].try_into().map_err(|_| SustError::BadConfig)?;
        if fast {
            verify_suite::<true>(&mut d, HEADER, pk, *steps, CONTEXT)
        } else {
            verify_chunks(&mut d, HEADER, pk, *steps, CONTEXT)
        }
    }

    fn execute(&self, accounts: &[AccountInfo], data: &[u8], program: &Program) -> ProgramResult {
        let [authority, session, vault, treasury, system, rest @ ..] = accounts else { return Err(SustError::BadInstruction.into()) };
        let (&purpose, payload) = data.split_first().ok_or(SustError::BadInstruction)?;
        self.active(authority, session)?;
        self.vault(vault)?;
        if system.key != &system_program::ID { return Err(SustError::WrongAddress.into()); }
        let mut s = session.try_borrow_mut_data()?;
        let mut v = vault.try_borrow_mut_data()?;
        self.current(&s, &v, vault.key)?;
        if s[S_STATUS] != STATUS_VERIFIED { return Err(SustError::WrongStatus.into()); }
        if s[PURPOSE] != purpose || s[S_CALL_HASH..S_MESSAGE] != call_hash(payload) {
            return Err(SustError::WrongCall.into());
        }
        if purpose != PROPOSE && v[V_HYBRID] & HYBRID != 0 {
            let ed = rd_key(&v, V_ED_PK);
            if *authority.key != ed && !rest.iter().any(|a| a.is_signer && *a.key == ed) {
                return Err(SustError::HybridSignerMissing.into());
            }
        }
        let treasury_bump = v[V_TREASURY_BUMP];
        let seeds: [&[u8]; 3] = [b"treasury", vault.key.as_ref(), &[treasury_bump]];
        if Pubkey::create_program_address(&seeds, self.id).map_err(|_| SustError::WrongAddress)? != *treasury.key {
            return Err(SustError::WrongAddress.into());
        }
        // Solana commits nonce, policy, effects and session close atomically.
        advance(&mut v, V_NONCE)?;
        s[S_STATUS] = STATUS_CONSUMED;
        drop(s);
        if purpose == NORMAL {
            drop(v);
            let (&selector, args) = payload.split_first().ok_or(SustError::BadInstruction)?;
            let mut call = Call { vault, treasury, system, rest, treasury_bump };
            (program.call)(&mut call, selector, args)?;
        } else {
            update_keys(&mut v, self.state_end, purpose, payload, Clock::get()?.slot)?;
        }
        close_account(session, authority)
    }
}

fn require_role(t: &[u8], who: &Pubkey, purpose: u8) -> ProgramResult {
    let role = if purpose == PROPOSE { RECOVERY } else { OPERATOR };
    if rd_key(t, role) != *who { return Err(SustError::WrongAuthority.into()); }
    Ok(())
}

fn valid_keys(hybrid: u8, pq: &[u8], op: Pubkey, ed: Pubkey, recovery: Pubkey, recovery_pq: &[u8]) -> ProgramResult {
    if pq == [0; 32] || pq == recovery_pq || op == recovery || op == Pubkey::default() || !op.is_on_curve()
        || hybrid > 1 || (hybrid == 0) != (ed == Pubkey::default())
        || (hybrid == 1 && (ed == recovery || !ed.is_on_curve()))
    { return Err(SustError::BadConfig.into()); }
    Ok(())
}

fn install(v: &mut [u8], state_end: usize, keys: &[u8]) -> ProgramResult {
    let t = &mut v[state_end..];
    advance(t, VERSION)?;
    t[OPERATOR..RECOVERY].copy_from_slice(&keys[32..64]);
    t[PENDING..RECOVERY_PQ].fill(0);
    v[V_PQ_PK..V_ED_PK].copy_from_slice(&keys[..32]);
    v[V_ED_PK..V_NONCE].copy_from_slice(&keys[64..]);
    Ok(())
}

fn update_keys(v: &mut [u8], state_end: usize, purpose: u8, keys: &[u8], now: u64) -> ProgramResult {
    let policy = v[V_HYBRID];
    let hybrid = policy & HYBRID;
    let keys = if purpose == MIGRATE {
        // The existing suite signs the next suite identifier and fresh keys.
        // Neither the hybrid requirement nor recovery authority may change.
        if keys.len() != 97 || keys[0] > 1 || keys[0] == ((policy & OP_FAST) >> 1)
            || keys[1..33] == v[V_PQ_PK..V_ED_PK]
        { return Err(SustError::BadConfig.into()); }
        &keys[1..]
    } else { keys };
    let t = &mut v[state_end..];
    if purpose == CANCEL && keys.is_empty() {
        if rd_u64(t, PENDING) == 0 { return Err(SustError::RecoveryNotReady.into()); }
        t[PENDING..RECOVERY_PQ].fill(0);
        return Ok(());
    }
    if !matches!(purpose, ROTATE | PROPOSE | MIGRATE) || keys.len() != 96 { return Err(SustError::BadInstruction.into()); }
    if rd_u64(t, PENDING) != 0 { return Err(SustError::RecoveryPending.into()); }
    valid_keys(hybrid, &keys[..32], rd_key(keys, 32), rd_key(keys, 64), rd_key(t, RECOVERY), &t[RECOVERY_PQ..])?;
    if purpose == MIGRATE {
        install(v, state_end, keys)?;
        v[V_HYBRID] = policy ^ OP_FAST;
        return Ok(());
    }
    if purpose == ROTATE { return install(v, state_end, keys); }
    let until = now.checked_add(rd_u64(t, DELAY)).ok_or(SustError::Overflow)?;
    put(t, PENDING, until);
    t[NEXT..RECOVERY_PQ].copy_from_slice(keys);
    Ok(())
}

fn finalize(v: &mut [u8], state_end: usize, now: u64) -> ProgramResult {
    let t = &v[state_end..];
    let slot = rd_u64(t, PENDING);
    if slot == 0 || now < slot { return Err(SustError::RecoveryNotReady.into()); }
    let keys: [u8; 96] = t[NEXT..RECOVERY_PQ].try_into().map_err(|_| SustError::BadConfig)?;
    advance(v, V_NONCE)?;
    install(v, state_end, &keys)
}

pub fn process(id: &Pubkey, accounts: &[AccountInfo], data: &[u8], program: &Program, genesis: &[u8; 32]) -> ProgramResult {
    let (&tag, data) = data.split_first().ok_or(SustError::BadInstruction)?;
    let dep = Deployment { id, genesis, state_end: VAULT_HEADER + program.state_len };
    if genesis == &[0; 32] || dep.state_end + TRAILER > 10240 { return Err(SustError::BadConfig.into()); }
    match (tag, accounts) {
        (32, _) => dep.init(accounts, data),
        (33, _) => dep.open(accounts, data),
        (34, [authority, session]) => dep.write(authority, session, data),
        (35, _) => dep.verify(accounts, data),
        (36, _) => dep.execute(accounts, data, program),
        (37 | 38, [refund, session]) if data.is_empty() => {
            session_kind(id, session)?;
            let d = session.try_borrow_data()?;
            if rd_key(&d, S_AUTHORITY) != *refund.key || refund.key == session.key {
                return Err(SustError::WrongAuthority.into());
            }
            if tag == 37 {
                require_signer(refund)?;
            } else if Clock::get()?.slot < rd_u64(&d, EXPIRY) {
                return Err(SustError::WrongStatus.into());
            }
            drop(d);
            close_account(session, refund)
        }
        (39, [vault]) if data.is_empty() => {
            dep.vault(vault)?;
            finalize(&mut vault.try_borrow_mut_data()?, dep.state_end, Clock::get()?.slot)
        }
        _ => Err(SustError::BadInstruction.into()),
    }
}
