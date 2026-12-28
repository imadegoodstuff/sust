//! Parameter constraints for generated guarded functions. Both Execute paths
//! have already authenticated the fixed treasury PDA before constructing Call.
use super::*;

const TOKEN_2022: Pubkey = solana_program::pubkey!("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
const ASSOCIATED_TOKEN_PROGRAM: Pubkey = solana_program::pubkey!("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
const MINT_LEN: usize = 82;

// Check only the canonical address. Never return bump seeds for signing.
fn check_derived(key: &Pubkey, seeds: &[&[u8]], program: &Pubkey) -> ProgramResult {
    if !Pubkey::try_find_program_address(seeds, program).is_some_and(|(address, _)| address == *key) {
        return Err(SustError::WrongAddress.into());
    }
    Ok(())
}

fn check_ata(key: &Pubkey, mint: &Pubkey, owner: &Pubkey, token_program: &Pubkey) -> ProgramResult {
    check_derived(key, &[owner.as_ref(), token_program.as_ref(), mint.as_ref()], &ASSOCIATED_TOKEN_PROGRAM)
}

// Both token programs use the same base Pack layouts.
fn option_tag(data: &[u8], off: usize) -> bool {
    matches!(data[off..off + 4], [0 | 1, 0, 0, 0])
}

fn check_token(
    account: &AccountInfo,
    program: &Pubkey,
    mint: Option<&Pubkey>,
    owner: Option<&Pubkey>,
) -> ProgramResult {
    checked_layout(account, program, mint, owner, false)
}

// The associated-token program initializes Token-2022 ATAs with ImmutableOwner.
// Accept exactly Account + ImmutableOwner(type=7, length=0) at the canonical
// address. No other TLV, padding, fee or hook is part of this account type.
fn checked_layout(
    account: &AccountInfo,
    program: &Pubkey,
    mint: Option<&Pubkey>,
    owner: Option<&Pubkey>,
    allow_ata: bool,
) -> ProgramResult {
    let d = account.try_borrow_data()?;
    if d.len() != TOKEN_ACCOUNT_LEN {
        if !allow_ata || *program != TOKEN_2022 || d.get(TOKEN_ACCOUNT_LEN..) != Some(&[2, 7, 0, 0, 0][..]) {
            return Err(SustError::NotTokenAccount.into());
        }
        check_ata(account.key, &rd_key(&d, 0), &rd_key(&d, 32), program)?;
    }
    if account.owner != program
        || account.executable
        || d[108] != 1 // initialized, not frozen
        || !option_tag(&d, 72)
        || !option_tag(&d, 109)
        || !option_tag(&d, 129)
    {
        return Err(SustError::NotTokenAccount.into());
    }
    if mint.is_some_and(|m| rd_key(&d, 0) != *m) {
        return Err(SustError::WrongAddress.into());
    }
    if owner.is_some_and(|o| rd_key(&d, 32) != *o) {
        return Err(SustError::WrongAuthority.into());
    }
    Ok(())
}

fn check_mint(mint: &AccountInfo, decimals: u8) -> ProgramResult {
    let d = mint.try_borrow_data()?;
    if *mint.owner != TOKEN_2022
        || mint.executable
        || d.len() != MINT_LEN
        || d[44] != decimals
        || d[45] != 1
        || !option_tag(&d, 0)
        || !option_tag(&d, 46)
    {
        return Err(SustError::WrongAccountType.into());
    }
    Ok(())
}

impl<'a, 'info> Call<'a, 'info> {
    pub fn require_signer(&self, key: &Pubkey) -> ProgramResult {
        require_signer(self.listed(key)?)
    }

    pub fn require_treasury_pda(&self, key: &Pubkey) -> ProgramResult {
        if self.treasury.key != key || *self.treasury.owner != system_program::ID {
            return Err(SustError::WrongAddress.into());
        }
        Ok(())
    }

    pub fn require_pda(&self, key: &Pubkey, seed: &Pubkey) -> ProgramResult {
        check_derived(key, &[b"sust", seed.as_ref()], self.vault.owner)
    }

    pub fn require_associated_token(&self, key: &Pubkey, mint: &Pubkey, owner: &Pubkey) -> ProgramResult {
        check_ata(key, mint, owner, &TOKEN_PROGRAM)?;
        self.require_token_account(key, Some(mint), Some(owner))
    }

    pub fn require_associated_token2022(
        &self,
        key: &Pubkey,
        mint: &Pubkey,
        decimals: u8,
        owner: &Pubkey,
    ) -> ProgramResult {
        check_ata(key, mint, owner, &TOKEN_2022)?;
        check_mint(self.listed(mint)?, decimals)?;
        checked_layout(self.listed(key)?, &TOKEN_2022, Some(mint), Some(owner), true)
    }

    pub fn require_token_account(&self, key: &Pubkey, mint: Option<&Pubkey>, owner: Option<&Pubkey>) -> ProgramResult {
        check_token(self.listed(key)?, &TOKEN_PROGRAM, mint, owner)
    }

    pub fn require_token2022_account(
        &self,
        key: &Pubkey,
        mint: &Pubkey,
        decimals: u8,
        owner: Option<&Pubkey>,
    ) -> ProgramResult {
        check_mint(self.listed(mint)?, decimals)?;
        check_token(self.listed(key)?, &TOKEN_2022, Some(mint), owner)
    }

    pub fn token2022_balance(&self, key: &Pubkey) -> Result<u64, ProgramError> {
        let account = self.listed(key)?;
        checked_layout(account, &TOKEN_2022, None, None, true)?;
        let d = account.try_borrow_data()?;
        Ok(rd_u64(&d, TOKEN_AMOUNT_OFFSET))
    }

    // Typed transfers are treasury-owner transfers, never delegate transfers.
    // Return no data borrows: CPI must be able to borrow the accounts again.
    fn check_pair(&self, from: &Pubkey, to: &Pubkey, program: &Pubkey, mint: Option<&Pubkey>) -> ProgramResult {
        let source = self.listed(from)?;
        let dest = self.listed(to)?;
        if from == to || !source.is_writable || !dest.is_writable {
            return Err(SustError::BadArguments.into());
        }
        if !self.listed(program)?.executable {
            return Err(ProgramError::IncorrectProgramId);
        }
        checked_layout(source, program, mint, Some(self.treasury.key), true)?;
        let source_mint = rd_key(&source.try_borrow_data()?, 0);
        checked_layout(dest, program, Some(&source_mint), None, true)
    }

    /// The original untyped path remains unchanged for existing programs.
    pub fn transfer_typed_token(&mut self, from: &Pubkey, to: &Pubkey, amount: u64) -> ProgramResult {
        self.check_pair(from, to, &TOKEN_PROGRAM, None)?;
        self.transfer_token(from, to, amount)
    }

    pub fn transfer_token2022(
        &mut self,
        from: &Pubkey,
        to: &Pubkey,
        mint: &Pubkey,
        decimals: u8,
        amount: u64,
    ) -> ProgramResult {
        let mint_info = self.listed(mint)?;
        check_mint(mint_info, decimals)?;
        self.check_pair(from, to, &TOKEN_2022, Some(mint))?;
        let ix = transfer_checked(from, to, mint, self.treasury.key, decimals, amount);
        let seeds: [&[u8]; 3] = [b"treasury", self.vault.key.as_ref(), &[self.treasury_bump]];
        invoke_signed(
            &ix,
            &[
                self.listed(from)?.clone(),
                mint_info.clone(),
                self.listed(to)?.clone(),
                self.treasury.clone(),
                self.listed(&TOKEN_2022)?.clone(),
            ],
            &[&seeds],
        )
    }
}

fn transfer_checked(
    from: &Pubkey,
    to: &Pubkey,
    mint: &Pubkey,
    treasury: &Pubkey,
    decimals: u8,
    amount: u64,
) -> Instruction {
    let mut data = [0u8; 10];
    data[0] = 12; // TokenInstruction::TransferChecked
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    data[9] = decimals;
    Instruction {
        program_id: TOKEN_2022,
        accounts: vec![
            AccountMeta::new(*from, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new(*to, false),
            AccountMeta::new_readonly(*treasury, true),
        ],
        data: data.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(id: u8) -> Pubkey {
        Pubkey::new_from_array([id; 32])
    }

    fn account(key: Pubkey, owner: Pubkey, data: Vec<u8>) -> AccountInfo<'static> {
        AccountInfo::new(
            Box::leak(Box::new(key)),
            false,
            true,
            Box::leak(Box::new(0)),
            data.leak(),
            Box::leak(Box::new(owner)),
            false,
        )
    }

    fn token(id: u8, authority: u8) -> AccountInfo<'static> {
        let mut data = vec![0; TOKEN_ACCOUNT_LEN];
        data[..32].copy_from_slice(key(1).as_ref());
        data[32..64].copy_from_slice(key(authority).as_ref());
        data[64] = 42;
        data[108] = 1;
        account(key(id), TOKEN_2022, data)
    }

    fn mint() -> AccountInfo<'static> {
        let mut data = vec![0; MINT_LEN];
        data[44] = 6;
        data[45] = 1;
        account(key(1), TOKEN_2022, data)
    }

    #[test]
    fn canonical_addresses_match_web3_and_still_require_valid_token_data() {
        // Independent web3.js findProgramAddressSync vectors: seed/owner [3;32],
        // mint [1;32], vault program [9;32], and each fixed token program.
        let pda = solana_program::pubkey!("8sAZWgsQZMbAyTmE75JDpzygQag6F2JDqSt3Vr5horUR");
        let classic = solana_program::pubkey!("4iVXddBZKmBBRndg5o9PCs4pG4kP59at3r7oD4kdM62i");
        let modern = solana_program::pubkey!("AaLVmdZ5HR9j4Ue2LvyxoigMcjCyix5DqN2eNdZdZmvf");
        let vault = account(key(8), key(9), vec![]);
        let treasury = account(key(3), system_program::ID, vec![]);
        let base = token(2, 3).try_borrow_data().unwrap().to_vec();
        let rest = [
            mint(), account(classic, TOKEN_PROGRAM, base.clone()), account(modern, TOKEN_2022, base.clone()),
            account(key(4), TOKEN_PROGRAM, base.clone()),
        ];
        let cx = Call { vault: &vault, treasury: &treasury, system: &treasury, rest: &rest, treasury_bump: 1 };
        cx.require_pda(&pda, &key(3)).unwrap();
        assert!(cx.require_pda(&pda, &key(4)).is_err());
        assert!(cx.require_pda(&classic, &key(3)).is_err());
        assert!(cx.require_treasury_pda(&pda).is_err());
        cx.require_associated_token(&classic, &key(1), &key(3)).unwrap();
        cx.require_associated_token2022(&modern, &key(1), 6, &key(3)).unwrap();
        assert!(cx.require_associated_token(&key(4), &key(1), &key(3)).is_err());
        assert!(cx.require_associated_token(&modern, &key(1), &key(3)).is_err());
        assert!(cx.require_associated_token2022(&modern, &key(1), 9, &key(3)).is_err());
        rest[1].try_borrow_mut_data().unwrap()[32] = 7;
        rest[2].try_borrow_mut_data().unwrap()[0] = 7;
        assert!(cx.require_associated_token(&classic, &key(1), &key(3)).is_err());
        assert!(cx.require_associated_token2022(&modern, &key(1), 6, &key(3)).is_err());

        let mut extended = base;
        extended.extend_from_slice(&[2, 7, 0, 0, 0]); // Account + ImmutableOwner TLV
        let rest = [mint(), account(modern, TOKEN_2022, extended)];
        let cx = Call { rest: &rest, ..cx };
        cx.require_associated_token2022(&modern, &key(1), 6, &key(3)).unwrap();
        assert_eq!(cx.token2022_balance(&modern).unwrap(), 42);
        assert!(cx.require_token2022_account(&modern, &key(1), 6, Some(&key(3))).is_err());
        rest[1].try_borrow_mut_data().unwrap()[166] = 8;
        assert!(cx.require_associated_token2022(&modern, &key(1), 6, &key(3)).is_err());
    }

    #[test]
    fn reject_extensions_and_invalid_base_layouts() {
        let m = mint();
        let t = token(2, 3);
        check_mint(&m, 6).unwrap();
        check_token(&t, &TOKEN_2022, Some(m.key), Some(&key(3))).unwrap();
        assert!(check_mint(&m, 9).is_err());
        assert!(check_token(&t, &TOKEN_PROGRAM, None, None).is_err());
        assert!(check_token(&t, &TOKEN_2022, Some(&key(4)), None).is_err());
        assert!(check_token(&t, &TOKEN_2022, None, Some(&key(4))).is_err());
        for size in [0, MINT_LEN - 1, MINT_LEN + 1, 166, 240] {
            let mut data = m.try_borrow_data().unwrap().to_vec();
            data.resize(size, 0);
            assert!(check_mint(&account(key(1), TOKEN_2022, data), 6).is_err());
        }
        for size in [0, 164, 166, 170, 240] {
            let mut data = t.try_borrow_data().unwrap().to_vec();
            data.resize(size, 0);
            assert!(check_token(&account(key(2), TOKEN_2022, data), &TOKEN_2022, None, None).is_err());
        }
        for (offset, value) in [(108, 0), (108, 2), (72, 2), (110, 1), (129, 3)] {
            let bad = token(2, 3);
            bad.try_borrow_mut_data().unwrap()[offset] = value;
            assert!(check_token(&bad, &TOKEN_2022, None, None).is_err());
        }
        m.try_borrow_mut_data().unwrap()[45] = 0;
        assert!(check_mint(&m, 6).is_err());
    }

    #[test]
    fn signer_treasury_and_transfer_authority_are_independent() {
        let treasury = account(key(3), system_program::ID, vec![]);
        let mut signer = account(key(8), system_program::ID, vec![]);
        signer.is_signer = true;
        let mut program = account(TOKEN_2022, key(9), vec![]);
        program.executable = true;
        let mut readonly = token(6, 4);
        readonly.is_writable = false;
        let rest = [mint(), token(2, 3), token(4, 5), readonly, signer, program];
        let cx = Call { vault: &treasury, treasury: &treasury, system: &treasury, rest: &rest, treasury_bump: 1 };
        cx.require_signer(&key(8)).unwrap();
        assert!(cx.require_signer(&key(4)).is_err());
        assert!(cx.require_signer(&key(9)).is_err());
        cx.require_treasury_pda(&key(3)).unwrap();
        assert!(cx.require_treasury_pda(&key(8)).is_err());
        cx.require_token2022_account(&key(2), &key(1), 6, Some(&key(3))).unwrap();
        assert_eq!(cx.token2022_balance(&key(2)), Ok(42));
        let pair = |a, b| cx.check_pair(&key(a), &key(b), &TOKEN_2022, Some(&key(1)));
        pair(2, 4).unwrap();
        assert!(pair(4, 2).is_err()); // treasury is not owner
        assert!(pair(2, 2).is_err());
        assert!(pair(2, 6).is_err());
        assert!(cx.check_pair(&key(2), &key(4), &TOKEN_PROGRAM, None).is_err());
        rest[2].try_borrow_mut_data().unwrap()[0] = 7;
        assert!(pair(2, 4).is_err());
    }

    #[test]
    fn transfer_checked_has_fixed_accounts_and_bytes() {
        let ix = transfer_checked(&key(2), &key(4), &key(1), &key(3), 6, 0x0807060504030201);
        assert_eq!(ix.program_id, TOKEN_2022);
        assert_eq!(ix.data, [12, 1, 2, 3, 4, 5, 6, 7, 8, 6]);
        assert_eq!(ix.accounts, [
            AccountMeta::new(key(2), false),
            AccountMeta::new_readonly(key(1), false),
            AccountMeta::new(key(4), false),
            AccountMeta::new_readonly(key(3), true),
        ]);
    }
}
