//! Transactions and transaction-related structures.

use std::{fmt, sync::Arc};

pub use zcash_primitives::transaction::TxVersion;

use zcash_primitives::transaction::{
    self as zp_tx,
    bytes::{
        BundleType, LegacyTransparentBundleBytes, SproutBundleBytes, SproutJoinSplitBytes,
        TransactionBodyBytes, TransparentEffectsBytes, TransparentOutputBytes,
        V7TransactionBodyBytes,
    },
};

mod auth_digest;
mod bundles;
pub(crate) mod compat;
mod hash;
mod joinsplit;
mod lock_time;
mod memo;
mod serialize;
mod sighash;
mod unmined;

#[cfg(any(test, feature = "proptest-impl"))]
#[allow(clippy::unwrap_in_result)]
pub mod arbitrary;
#[cfg(any(test, feature = "proptest-impl"))]
mod test_signing;
#[cfg(any(test, feature = "proptest-impl"))]
pub mod test_signing_pq;
#[cfg(test)]
mod test_signing_tests;
#[cfg(test)]
mod tests;

pub use crate::sapling::FieldNotPresent;
pub use auth_digest::AuthDigest;
pub use bundles::{OrchardBundle, SaplingBundle, SaplingOutput, SaplingSpend};
pub use compat::TransparentInput;
pub use hash::{Hash, WtxId};
pub use joinsplit::JoinSplitData;
pub use lock_time::LockTime;
pub use memo::Memo;
pub use serialize::{
    SerializedTransaction, MIN_TRANSPARENT_TX_SIZE, MIN_TRANSPARENT_TX_V4_SIZE,
    MIN_TRANSPARENT_TX_V5_SIZE, MIN_TX_SIZE,
};
pub use sighash::{HashType, SigHash, SigHasher};
#[cfg(any(test, feature = "proptest-impl"))]
pub use test_signing::TransparentSigningKey;
#[cfg(any(test, feature = "proptest-impl"))]
pub use test_signing::V7Coinbase;
#[cfg(any(test, feature = "proptest-impl"))]
pub use test_signing_pq::PqSigningKey;
pub use unmined::{
    zip317, UnminedTx, UnminedTxId, VerifiedUnminedTx, MEMPOOL_TRANSACTION_COST_THRESHOLD,
};

use crate::{
    amount::{Amount, NegativeAllowed, NonNegative},
    block,
    parameters::NetworkUpgrade,
    serialization::SerializationError,
    transparent,
    value_balance::ValueBalance,
    Error,
};

/// A Zcash transaction, wrapping `zcash_primitives::transaction::CompressedTransaction`.
///
/// - Parse does no curve arithmetic: point rules are checked by [`Transaction::decompress`]
/// - Everything else `zcash_primitives` rejects at parse is rejected here, so accessors can't fail
/// - Equality = encoding equality, authorizing data included
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction(pub(crate) zp_tx::CompressedTransaction);

impl Transaction {
    /// Access the inner `zcash_primitives::transaction::CompressedTransaction`.
    pub fn compressed(&self) -> &zp_tx::CompressedTransaction {
        &self.0
    }

    /// Converts to the typed `zcash_primitives` transaction, checking the point rules that
    /// parsing defers.
    ///
    /// - Sapling: `cv` canonical & not small order, spend `rk` canonical
    /// - Orchard/Ironwood: `cv_net` & `rk` canonical, `rk` != identity, `epk` canonical & != identity
    /// - v1-v4 get the Canopy branch ID as a placeholder (not on the wire)
    pub fn decompress(&self) -> Result<zp_tx::Transaction, Error> {
        self.0
            .clone()
            .decompress(zcash_protocol::consensus::BranchId::Canopy)
            .map_err(|error| Error::InvalidPointEncoding(Arc::new(error)))
    }

    /// Compresses a typed `zcash_primitives` transaction, running the parse-time checks.
    pub fn from_decompressed(transaction: &zp_tx::Transaction) -> Result<Self, SerializationError> {
        check(transaction.compress()?)
    }

    /// Returns the transaction version.
    pub fn tx_version(&self) -> TxVersion {
        self.0.version()
    }

    /// Returns the numeric version of this transaction.
    #[allow(unreachable_patterns)]
    pub fn version(&self) -> u32 {
        match self.0.version() {
            TxVersion::Sprout(v) => v,
            TxVersion::V3 => 3,
            TxVersion::V4 => 4,
            TxVersion::V5 => 5,
            TxVersion::V6 => 6,
            TxVersion::V7 => 7,
            _ => panic!("unsupported transaction version"),
        }
    }

    /// Returns `true` if this is an overwinter or later transaction.
    pub fn is_overwintered(&self) -> bool {
        !matches!(self.0.version(), TxVersion::Sprout(_))
    }

    /// Get the network upgrade for this transaction, if any (V5+).
    pub fn network_upgrade(&self) -> Option<NetworkUpgrade> {
        // Only V5+ transactions encode a consensus branch ID.
        self.0
            .consensus_branch_id()
            .and_then(compat::branch_id_to_network_upgrade)
    }

    /// Compute the sighash for this transaction.
    ///
    /// `pq_spent_outputs` holds the outpoint and post-quantum (PQ) coin that each PQ input spends,
    /// in PQ input order, see [`SigHasher::new`].
    ///
    /// Returns an error if `network_upgrade` doesn't match the transaction's consensus branch ID,
    /// if a V5 or later transaction isn't given one previous output for each transparent input
    /// and one PQ coin for each PQ input, or if the transaction breaks a point rule
    /// ([`Transaction::decompress`]). Also returns an error for the shielded sighash of a V7
    /// transaction, which has no shared one, or if `hash_type` is not [`sighash::HashType::ALL`]
    /// on a V7 transaction ([ZIP 248]).
    ///
    /// [ZIP 248]: https://zips.z.cash/zip-0248#variant-0-signature-digest
    pub fn sighash(
        &self,
        network_upgrade: NetworkUpgrade,
        hash_type: sighash::HashType,
        all_previous_outputs: Arc<Vec<transparent::Output>>,
        pq_spent_outputs: Arc<Vec<(transparent::OutPoint, transparent::PqOutput)>>,
        input_index_script_code: Option<(usize, Vec<u8>)>,
    ) -> Result<sighash::SigHash, Error> {
        if self.tx_version() == TxVersion::V7 {
            if input_index_script_code.is_none() {
                return Err(Error::Conversion(
                    "a V7 transaction has no shared shielded sighash".into(),
                ));
            }
            if hash_type != sighash::HashType::ALL {
                return Err(Error::Conversion(
                    "V7 transparent inputs only support SIGHASH_ALL".into(),
                ));
            }
        }

        let hasher = sighash::SigHasher::new(
            self,
            network_upgrade,
            all_previous_outputs,
            pq_spent_outputs,
        )?;
        Ok(hasher.sighash(hash_type, input_index_script_code))
    }

    /// Returns a [`SigHasher`] for this transaction.
    ///
    /// `pq_spent_outputs` holds the outpoint and post-quantum (PQ) coin that each PQ input spends,
    /// in PQ input order, see [`SigHasher::new`].
    ///
    /// Returns an error if `network_upgrade` doesn't match the transaction's consensus branch ID,
    /// if a V5 or later transaction isn't given one previous output for each transparent input
    /// and one PQ coin for each PQ input, or if the transaction breaks a point rule
    /// ([`Transaction::decompress`]).
    pub fn sighasher(
        &self,
        network_upgrade: NetworkUpgrade,
        all_previous_outputs: Arc<Vec<transparent::Output>>,
        pq_spent_outputs: Arc<Vec<(transparent::OutPoint, transparent::PqOutput)>>,
    ) -> Result<sighash::SigHasher, Error> {
        sighash::SigHasher::new(
            self,
            network_upgrade,
            all_previous_outputs,
            pq_spent_outputs,
        )
    }

    /// Get this transaction's lock time.
    pub fn lock_time(&self) -> Option<LockTime> {
        let lock_time = compat::u32_to_lock_time(self.0.lock_time());

        if lock_time == LockTime::unlocked() {
            return None;
        }

        // The lock time applies to the whole transaction, so a post-quantum input's sequence
        // number turns it on, as a legacy input's does. This lets a transaction with only
        // post-quantum inputs use a lock time.
        let has_sequence_number_enabling_lock_time = self
            .transparent_inputs()
            .map(|input| input.sequence)
            .chain(self.pq_transparent_inputs().map(|input| input.sequence))
            .any(|sequence| sequence != u32::MAX);

        if has_sequence_number_enabling_lock_time {
            Some(lock_time)
        } else {
            None
        }
    }

    /// Get the raw lock time value as a `u32`.
    pub fn raw_lock_time(&self) -> u32 {
        self.0.lock_time()
    }

    /// Returns `true` if `lock_time` is a [`LockTime::Time`] and is not disabled by sequence numbers.
    pub fn lock_time_is_time(&self) -> bool {
        matches!(self.lock_time(), Some(LockTime::Time(_)))
    }

    /// Get the expiry height for this transaction, if any (V3+).
    ///
    /// Returns `None` if the transaction is Sprout, or if `nExpiryHeight == 0`
    /// (which means "no expiry" per the Zcash protocol spec).
    ///
    /// Returns the raw wire value, which can exceed [`block::Height::MAX`]: the ZIP-203
    /// maximum of 499,999,999 is a verifier rule, not a limit of this accessor, so an
    /// out-of-range value must reach the verifier to be rejected.
    pub fn expiry_height(&self) -> Option<block::Height> {
        match self.tx_version() {
            TxVersion::Sprout(_) => None,
            _ => match u32::from(self.0.expiry_height()) {
                0 => None,
                raw => Some(block::Height(raw)),
            },
        }
    }

    /// Get the version group ID for this transaction, if any.
    pub fn version_group_id(&self) -> Option<u32> {
        match self.tx_version() {
            TxVersion::Sprout(_) => None,
            v => Some(v.version_group_id()),
        }
    }

    /// The transparent bundle of a V1-V6 transaction.
    fn legacy_transparent(&self) -> Option<&LegacyTransparentBundleBytes> {
        match self.0.body() {
            TransactionBodyBytes::Legacy(body) => Some(body.transparent()),
            TransactionBodyBytes::V5(body) => Some(body.transparent()),
            TransactionBodyBytes::V6(body) => Some(body.transparent()),
            TransactionBodyBytes::V7(_) => None,
        }
    }

    fn v7(&self) -> Option<&V7TransactionBodyBytes> {
        self.0.body().as_v7()
    }

    /// The transparent inputs as encoded, without the post-quantum ones of a V7 transaction.
    ///
    /// Unlike [`Self::inputs`], this copies and converts nothing.
    pub fn transparent_inputs(&self) -> impl ExactSizeIterator<Item = TransparentInput<'_>> + '_ {
        let legacy = self.legacy_transparent();
        let v7 = self
            .v7()
            .and_then(|body| Some((body.transparent()?, body.transparent_auth())));
        let count = match (legacy, v7) {
            (Some(bundle), _) => bundle.inputs().len(),
            (None, Some((effects, _))) => effects.inputs().len(),
            (None, None) => 0,
        };

        (0..count).map(move |index| match (legacy, v7) {
            (Some(bundle), _) => {
                let input = &bundle.inputs()[index];
                TransparentInput {
                    prevout: input.prevout(),
                    script_sig: input.script_sig().as_bytes(),
                    sequence: input.sequence(),
                }
            }
            (None, Some((effects, auth))) => {
                let input = &effects.inputs()[index];
                let auth = auth.expect("parsing checks that V7 inputs have authorizing data");
                TransparentInput {
                    prevout: input.prevout(),
                    script_sig: auth.inputs()[index].script_sig().as_bytes(),
                    sequence: input.sequence(),
                }
            }
            (None, None) => {
                unreachable!("a transaction without a transparent bundle has no inputs")
            }
        })
    }

    /// The transparent outputs, without the post-quantum ones of a V7 transaction.
    fn output_bytes(&self) -> &[TransparentOutputBytes] {
        match (self.legacy_transparent(), self.v7()) {
            (Some(bundle), _) => bundle.outputs(),
            (None, Some(body)) => body.transparent().map_or(&[], |effects| effects.outputs()),
            (None, None) => &[],
        }
    }

    /// Get the transparent inputs, converted to Zebra types.
    pub fn inputs(&self) -> Vec<transparent::Input> {
        self.transparent_inputs()
            .map(|input| {
                compat::input_from_bytes(input)
                    .expect("parsing checks the height of every null-prevout input")
            })
            .collect()
    }

    /// Get the transparent outputs, converted to Zebra types.
    pub fn outputs(&self) -> Vec<transparent::Output> {
        self.output_bytes()
            .iter()
            .map(|output| {
                compat::output_from_bytes(output).expect("parsing checks every output value")
            })
            .collect()
    }

    /// Get the post-quantum inputs of a V7 transparent bundle, converted to Zebra types.
    ///
    /// Other transactions have no post-quantum inputs.
    pub fn pq_inputs(&self) -> Vec<transparent::PqInput> {
        self.pq_transparent_inputs()
            .map(|input| transparent::PqInput {
                outpoint: input.outpoint(),
                sequence: input.sequence,
                unlock_script: transparent::Script::new(input.script_sig),
            })
            .collect()
    }

    fn v7_transparent(&self) -> Option<&TransparentEffectsBytes> {
        self.v7().and_then(V7TransactionBodyBytes::transparent)
    }

    /// V7 post-quantum inputs as encoded, in PQ input order (no copy, unlike [`Self::pq_inputs`])
    pub fn pq_transparent_inputs(
        &self,
    ) -> impl ExactSizeIterator<Item = TransparentInput<'_>> + '_ {
        // No authorizing data = no inputs (`check_v7`)
        let (inputs, auth) = self
            .v7()
            .and_then(|body| Some((body.transparent()?, body.transparent_auth()?)))
            .map_or((&[][..], &[][..]), |(effects, auth)| {
                (effects.pq_inputs(), auth.pq_inputs())
            });

        inputs
            .iter()
            .zip(auth)
            .map(|(input, auth)| TransparentInput {
                prevout: input.prevout(),
                script_sig: auth.script_sig().as_bytes(),
                sequence: input.sequence(),
            })
    }

    /// Returns the outpoints spent by the post-quantum inputs of a V7 transparent bundle.
    ///
    /// Unlike [`Self::pq_inputs`], this doesn't copy the input scripts, which can each be
    /// 174,080 bytes.
    pub fn pq_spent_outpoints(&self) -> impl Iterator<Item = transparent::OutPoint> + '_ {
        self.pq_transparent_inputs().map(|input| input.outpoint())
    }

    /// Returns the unlock scripts of the post-quantum inputs of a V7 transparent bundle, in PQ
    /// input order.
    ///
    /// Unlike [`Self::pq_inputs`], this doesn't copy the scripts, which can each be 174,080
    /// bytes.
    pub fn pq_unlock_scripts(&self) -> impl Iterator<Item = &[u8]> + '_ {
        self.pq_transparent_inputs().map(|input| input.script_sig)
    }

    /// Returns the number of post-quantum outputs of a V7 transparent bundle.
    ///
    /// Unlike [`Self::pq_outputs`], this doesn't convert the outputs.
    pub fn pq_output_count(&self) -> usize {
        self.v7_transparent()
            .map_or(0, |effects| effects.pq_outputs().len())
    }

    /// Get the post-quantum outputs of a V7 transparent bundle, converted to Zebra types.
    ///
    /// Post-quantum output `j` has the output index `self.outputs().len() + j`. Other
    /// transactions have no post-quantum outputs.
    pub fn pq_outputs(&self) -> Vec<transparent::PqOutput> {
        self.v7_transparent()
            .into_iter()
            .flat_map(|effects| effects.pq_outputs())
            .map(|output| {
                compat::pq_output_from_bytes(output)
                    .expect("parsing checks every post-quantum output")
            })
            .collect()
    }

    /// Returns `true` if this transaction has legacy or post-quantum transparent inputs.
    ///
    /// Reads the bundle's input counts directly: `inputs()` rebuilds and converts the whole
    /// input vector, which is wasteful when only the count is needed.
    pub fn has_transparent_inputs(&self) -> bool {
        self.transparent_inputs().len() > 0 || self.pq_transparent_inputs().len() > 0
    }

    /// Returns `true` if this transaction has legacy or post-quantum transparent outputs.
    ///
    /// Reads the bundle's output counts directly: `outputs()` rebuilds and converts the whole
    /// output vector, which is wasteful when only the count is needed.
    pub fn has_transparent_outputs(&self) -> bool {
        !self.output_bytes().is_empty() || self.pq_output_count() > 0
    }

    /// Returns the number of transparent outputs, without the post-quantum ones.
    pub fn transparent_output_count(&self) -> usize {
        self.output_bytes().len()
    }

    /// Returns `true` if this transaction has post-quantum transparent inputs or outputs, which
    /// [`Self::inputs`], [`Self::outputs`] and the methods based on them leave out.
    pub fn has_pq_transparent_data(&self) -> bool {
        self.v7_transparent().is_some_and(|effects| {
            !effects.pq_inputs().is_empty() || !effects.pq_outputs().is_empty()
        })
    }

    /// Returns `true` if this transaction has transparent inputs or outputs.
    pub fn has_transparent_inputs_or_outputs(&self) -> bool {
        self.has_transparent_inputs() || self.has_transparent_outputs()
    }

    /// Returns `true` if this is a coinbase transaction.
    ///
    /// A V7 transaction is a coinbase transaction if and only if it has a coinbase bundle. An
    /// earlier transaction is one if it has exactly one transparent input, with a null prevout.
    pub fn is_coinbase(&self) -> bool {
        match self.v7() {
            Some(body) => body.coinbase().is_some(),
            None => {
                let mut inputs = self.transparent_inputs();
                inputs.len() == 1
                    && inputs
                        .next()
                        .is_some_and(|input| compat::is_null_prevout(input.prevout))
            }
        }
    }

    /// Returns the coinbase bundle of a V7 coinbase transaction.
    pub fn coinbase_bundle(&self) -> Option<zp_tx::zip248::CoinbaseBundle> {
        self.v7()?.coinbase().map(|bundle| {
            bundle
                .to_coinbase_bundle()
                .expect("parsing checks the coinbase bundle")
        })
    }

    /// Returns the value pool deltas that a V7 transaction encodes.
    pub fn v7_value_pool_deltas(&self) -> Option<zp_tx::zip248::ValuePoolDeltas> {
        self.v7().map(|body| {
            body.to_value_pool_deltas()
                .expect("parsing checks the value pool deltas")
        })
    }

    /// Returns the block height that this transaction states as a coinbase transaction, if any.
    ///
    /// Before V7, the height is in the script of the first input, which has a null prevout. A V7
    /// coinbase transaction has no input, and states its height in its coinbase bundle:
    ///
    /// > A v7 coinbase transaction has no coinbase script. Its block height and miner-chosen data
    /// > are encoded in the coinbase bundle.
    ///
    /// <https://zips.z.cash/zip-0248#coinbase-identification-and-metadata>
    ///
    /// A V7 transaction is only a coinbase transaction if it has a coinbase bundle, so this
    /// never reads the height of a V7 transaction from an input. It returns `None` for a height
    /// above [`block::Height::MAX`], which a coinbase bundle can state.
    ///
    /// This does not check that the transaction is a valid coinbase transaction. It converts only
    /// the first input, because `inputs()` converts and copies them all.
    pub fn coinbase_height(&self) -> Option<block::Height> {
        if let Some(body) = self.v7() {
            return body
                .coinbase()
                .and_then(|bundle| block::Height::try_from(bundle.block_height()).ok());
        }

        let first = self.transparent_inputs().next()?;

        match compat::input_from_bytes(first)
            .expect("parsing checks the height of every null-prevout input")
        {
            transparent::Input::Coinbase { height, .. } => Some(height),
            transparent::Input::PrevOut { .. } => None,
        }
    }

    /// Returns `true` if this is not a coinbase transaction, and has valid inputs for a
    /// non-coinbase transaction, that is, none of its legacy or post-quantum transparent inputs
    /// has a null prevout.
    ///
    /// A V7 coinbase transaction has a coinbase bundle, and no null prevout.
    ///
    /// # Consensus
    ///
    /// > A transparent input in a non-coinbase transaction MUST NOT have a null prevout.
    ///
    /// <https://zips.z.cash/protocol/protocol.pdf#txnconsensus>
    ///
    /// > A PQ input MUST NOT reference the null outpoint.
    ///
    /// <https://zips.z.cash/zip-0248>
    ///
    /// Note that a transaction can return `false` from both [`Transaction::is_coinbase`] and
    /// this method, for example a transaction with a null-prevout input alongside other
    /// inputs. Such transactions are rejected by the verifier.
    pub fn is_valid_non_coinbase(&self) -> bool {
        !self.is_coinbase()
            && self
                .transparent_inputs()
                .chain(self.pq_transparent_inputs())
                .all(|input| !input.has_null_prevout())
    }

    /// Returns the outpoints spent by this transaction's transparent inputs: those of its legacy
    /// inputs, then those of its post-quantum inputs.
    ///
    /// Both kinds of coin share one UTXO set, so every check that looks for spends must see both.
    pub fn spent_outpoints(&self) -> impl Iterator<Item = transparent::OutPoint> + '_ {
        self.inputs()
            .into_iter()
            .filter_map(|input| input.outpoint())
            .chain(self.pq_spent_outpoints())
    }

    /// Compute the hash (txid) of this transaction.
    pub fn hash(&self) -> Hash {
        let txid_bytes: [u8; 32] = *self.0.txid().as_ref();
        Hash(txid_bytes)
    }

    /// Compute the authorizing data commitment for this transaction.
    ///
    /// Returns `None` for pre-V5 transactions (which don't have auth digests).
    pub fn auth_digest(&self) -> Option<AuthDigest> {
        let hash = self.0.auth_commitment(&()).expect(
            "only the digests of unrecognized bundles can be missing, and Zebra \
             does not parse or build transactions that have them",
        )?;
        let digest_bytes: [u8; 32] = hash.as_bytes().try_into().ok()?;

        Some(AuthDigest(digest_bytes))
    }

    /// Compute the unmined transaction ID for this transaction.
    pub fn unmined_id(&self) -> UnminedTxId {
        match self.auth_digest() {
            Some(auth_digest) => UnminedTxId::Witnessed(WtxId {
                id: self.hash(),
                auth_digest,
            }),
            None => UnminedTxId::Legacy(self.hash()),
        }
    }

    /// Returns the Sprout bundle of a V2-V4 transaction, if it has JoinSplits.
    pub fn sprout_bundle(&self) -> Option<&SproutBundleBytes> {
        self.0.body().as_legacy()?.sprout()
    }

    /// Returns the number of JoinSplit descriptions in this transaction.
    pub fn joinsplit_count(&self) -> usize {
        self.sprout_bundle()
            .map_or(0, |bundle| bundle.joinsplits().len())
    }

    /// Returns `true` if this transaction has Sprout JoinSplit data.
    pub fn has_sprout_joinsplit_data(&self) -> bool {
        self.sprout_bundle().is_some()
    }

    /// Iterate over the Sprout JoinSplit descriptions, as encoded.
    pub fn sprout_joinsplit_descriptions(
        &self,
    ) -> impl Iterator<Item = &SproutJoinSplitBytes> + '_ {
        self.sprout_bundle()
            .into_iter()
            .flat_map(|bundle| bundle.joinsplits())
    }

    /// Access the Sprout nullifiers in this transaction.
    pub fn sprout_nullifiers(&self) -> impl Iterator<Item = crate::sprout::Nullifier> + '_ {
        self.sprout_joinsplit_descriptions()
            .flat_map(|js| js.nullifiers().iter().copied())
            .map(crate::sprout::Nullifier::from)
    }

    /// Access the Sprout note commitments in this transaction.
    pub fn sprout_note_commitments(
        &self,
    ) -> impl Iterator<Item = crate::sprout::commitment::NoteCommitment> + '_ {
        self.sprout_joinsplit_descriptions()
            .flat_map(|js| js.commitments().iter().copied())
            .map(crate::sprout::commitment::NoteCommitment::from)
    }

    /// Returns vpub_old values (amounts entering the Sprout pool).
    pub fn output_values_to_sprout(&self) -> Vec<i64> {
        self.sprout_joinsplit_descriptions()
            .map(|js| sprout_value(js.vpub_old()))
            .collect()
    }

    /// Returns vpub_new values (amounts leaving the Sprout pool).
    pub fn input_values_from_sprout(&self) -> Vec<i64> {
        self.sprout_joinsplit_descriptions()
            .map(|js| sprout_value(js.vpub_new()))
            .collect()
    }

    /// Access the JoinSplit public validating key, if any.
    pub fn sprout_joinsplit_pub_key(
        &self,
    ) -> Option<crate::primitives::ed25519::VerificationKeyBytes> {
        self.sprout_bundle().map(|bundle| {
            crate::primitives::ed25519::VerificationKeyBytes::from(*bundle.joinsplit_pubkey())
        })
    }

    /// Returns the Sapling bundle, if this transaction has Sapling spends or outputs.
    pub fn sapling_bundle(&self) -> Option<SaplingBundle<'_>> {
        SaplingBundle::new(self.0.body()).expect("parsing checks the Sapling bundle")
    }

    /// Returns `true` if this transaction has Sapling shielded data.
    pub fn has_sapling_shielded_data(&self) -> bool {
        self.sapling_bundle().is_some()
    }

    /// Access the Sapling nullifiers in this transaction.
    pub fn sapling_nullifiers(&self) -> impl Iterator<Item = crate::sapling::Nullifier> + '_ {
        self.sapling_spends()
            .map(|spend| crate::sapling::Nullifier::from(*spend.nullifier))
    }

    /// Access the Sapling spend descriptions, as encoded.
    pub fn sapling_spends(&self) -> impl Iterator<Item = SaplingSpend<'_>> + '_ {
        self.sapling_bundle()
            .into_iter()
            .flat_map(|bundle| bundle.spends())
    }

    /// Returns the number of Sapling spends.
    pub fn sapling_spends_count(&self) -> usize {
        self.sapling_bundle()
            .map_or(0, |bundle| bundle.spend_count())
    }

    /// Access the Sapling output descriptions, as encoded.
    pub fn sapling_outputs(&self) -> impl Iterator<Item = SaplingOutput<'_>> + '_ {
        self.sapling_bundle()
            .into_iter()
            .flat_map(|bundle| bundle.outputs())
    }

    /// Access the Sapling note commitments in this transaction.
    pub fn sapling_note_commitments(
        &self,
    ) -> impl Iterator<Item = sapling_crypto::note::ExtractedNoteCommitment> + '_ {
        self.sapling_outputs().map(|output| {
            sapling_crypto::note::ExtractedNoteCommitment::from_bytes(output.cmu)
                .expect("parsing checks every Sapling note commitment")
        })
    }

    /// Iterate over deduplicated Sapling anchors as zebra tree roots.
    pub fn sapling_anchors(&self) -> Vec<crate::sapling::tree::Root> {
        let mut seen = Vec::new();
        for spend in self.sapling_spends() {
            let root = crate::sapling::tree::Root::try_from(*spend.anchor)
                .expect("parsing checks every Sapling anchor");
            if !seen.contains(&root) {
                seen.push(root);
            }
        }
        seen
    }

    /// Get the Sapling value balance.
    pub fn sapling_value_balance(&self) -> ValueBalance<NegativeAllowed> {
        ValueBalance::from_sapling_amount(
            self.sapling_bundle()
                .map_or(Amount::zero(), |bundle| bundle.value_balance()),
        )
    }

    /// Returns the Orchard bundle, if this transaction has Orchard actions.
    pub fn orchard_bundle(&self) -> Option<OrchardBundle<'_>> {
        self.orchard_protocol_bundle(::orchard::ValuePool::Orchard)
    }

    fn orchard_protocol_bundle(&self, pool: ::orchard::ValuePool) -> Option<OrchardBundle<'_>> {
        OrchardBundle::new(self.0.body(), self.0.consensus_branch_id(), pool)
            .expect("parsing checks the Orchard and Ironwood bundles")
    }

    /// Returns `true` if this transaction has Orchard shielded data.
    pub fn has_orchard_shielded_data(&self) -> bool {
        self.orchard_bundle().is_some()
    }

    /// Access the Orchard nullifiers in this transaction.
    pub fn orchard_nullifiers(&self) -> impl Iterator<Item = crate::orchard::Nullifier> + '_ {
        self.orchard_actions().map(|action| {
            crate::orchard::Nullifier::try_from(*action.nullifier())
                .expect("parsing checks every Orchard nullifier")
        })
    }

    /// Access the Orchard actions, as encoded.
    pub fn orchard_actions(&self) -> impl Iterator<Item = &zp_tx::bytes::OrchardActionBytes> + '_ {
        self.orchard_bundle()
            .into_iter()
            .flat_map(|bundle| bundle.actions())
    }

    /// Access Orchard note commitments.
    pub fn orchard_note_commitments(
        &self,
    ) -> impl Iterator<Item = ::orchard::note::ExtractedNoteCommitment> + '_ {
        self.orchard_actions().map(orchard_note_commitment)
    }

    /// Access the Orchard flags, if any.
    pub fn orchard_flags(&self) -> Option<::orchard::bundle::Flags> {
        self.orchard_bundle().map(|bundle| bundle.flags())
    }

    /// Access the Orchard anchor as a zebra tree root, if any.
    pub fn orchard_anchor(&self) -> Option<crate::orchard::tree::Root> {
        self.orchard_bundle()
            .and_then(|bundle| crate::orchard::tree::Root::try_from(*bundle.anchor()).ok())
    }

    /// Get the Orchard value balance.
    pub fn orchard_value_balance(&self) -> ValueBalance<NegativeAllowed> {
        ValueBalance::from_orchard_amount(
            self.orchard_bundle()
                .map_or(Amount::zero(), |bundle| bundle.value_balance()),
        )
    }

    // Ironwood (NU6.3 onward).
    //
    // Ironwood reuses the Orchard action and proof system, so its bundle has the Orchard bundle's
    // shape. These accessors mirror the Orchard ones above, but convert into Zebra's
    // type-distinct `crate::ironwood` newtypes so the two pools' nullifiers and note commitments
    // can never be interchanged.

    /// Returns the Ironwood bundle, if this transaction has Ironwood actions.
    pub fn ironwood_bundle(&self) -> Option<OrchardBundle<'_>> {
        self.orchard_protocol_bundle(::orchard::ValuePool::Ironwood)
    }

    /// Returns `true` if this transaction has an Ironwood bundle.
    pub fn has_ironwood_shielded_data(&self) -> bool {
        self.ironwood_bundle().is_some()
    }

    /// Access the Ironwood nullifiers in this transaction.
    pub fn ironwood_nullifiers(&self) -> impl Iterator<Item = crate::ironwood::Nullifier> + '_ {
        self.ironwood_actions().map(|action| {
            let nullifier = crate::orchard::Nullifier::try_from(*action.nullifier())
                .expect("parsing checks every Ironwood nullifier");
            crate::ironwood::Nullifier::from(nullifier)
        })
    }

    /// Access the Ironwood actions, as encoded.
    pub fn ironwood_actions(&self) -> impl Iterator<Item = &zp_tx::bytes::OrchardActionBytes> + '_ {
        self.ironwood_bundle()
            .into_iter()
            .flat_map(|bundle| bundle.actions())
    }

    /// Access Ironwood note commitments.
    pub fn ironwood_note_commitments(
        &self,
    ) -> impl Iterator<Item = ::orchard::note::ExtractedNoteCommitment> + '_ {
        self.ironwood_actions().map(orchard_note_commitment)
    }

    /// Access the Ironwood flags, if any.
    pub fn ironwood_flags(&self) -> Option<::orchard::bundle::Flags> {
        self.ironwood_bundle().map(|bundle| bundle.flags())
    }

    /// Access the Ironwood anchor as a zebra tree root, if any.
    pub fn ironwood_anchor(&self) -> Option<crate::orchard::tree::Root> {
        self.ironwood_bundle()
            .and_then(|bundle| crate::orchard::tree::Root::try_from(*bundle.anchor()).ok())
    }

    /// Returns `true` unless this transaction has an Ironwood bundle that enables neither
    /// spends nor outputs.
    pub fn has_enough_ironwood_flags(&self) -> bool {
        self.ironwood_flags()
            .is_none_or(|flags| flags.spends_enabled() || flags.outputs_enabled())
    }

    /// Get the Ironwood value balance.
    ///
    /// Positive values are added to this transaction's value pool, and removed from the Ironwood
    /// chain value pool. Negative values are removed from this transaction, and added to the
    /// Ironwood pool. This is zero for transactions without an Ironwood bundle.
    ///
    /// <https://zebra.zfnd.org/dev/rfcs/0012-value-pools.html#definitions>
    pub fn ironwood_value_balance(&self) -> ValueBalance<NegativeAllowed> {
        ValueBalance::from_ironwood_amount(
            self.ironwood_bundle()
                .map_or(Amount::zero(), |bundle| bundle.value_balance()),
        )
    }

    /// The ZIP 233 NSM value pool delta of a V7 transaction, zero if absent or before V7.
    fn nsm_value_pool_delta(&self) -> i64 {
        self.v7()
            .and_then(|body| body.zec_value_pool_delta(BundleType::ZIP233_NSM))
            .unwrap_or(0)
    }

    /// Get the ZIP 233 NSM value balance (`mValuePoolDeltas[NSMBundleId]`).
    ///
    /// Returns the raw signed NSM value pool delta for a V7 transaction, or zero if absent or
    /// before V7. Valid removals from circulation have a negative delta (`-zip233_amount`): value
    /// leaves the transparent transaction value pool and enters the NSM reserve (leaves
    /// circulation).
    ///
    /// [ZIP 233]: https://zips.z.cash/zip-0233
    pub fn nsm_value_balance(&self) -> ValueBalance<NegativeAllowed> {
        let amount: Amount<NegativeAllowed> = Amount::try_from(self.nsm_value_pool_delta())
            .expect("parsing checks the value pool deltas");

        ValueBalance::from_nsm_amount(amount)
    }

    /// Returns the value this transaction removes from circulation ([ZIP 233]).
    ///
    /// For a V7 transaction with a nonpositive NSM value pool delta (`bundleType = 6`), this is
    /// the negated delta. Returns zero if the delta is absent, positive (invalid under consensus),
    /// or if this is a pre-V7 transaction.
    ///
    /// [ZIP 233]: https://zips.z.cash/zip-0233
    pub fn zip233_amount(&self) -> Amount<NonNegative> {
        // The delta is within the monetary range, so negating it can't overflow.
        Amount::try_from(-self.nsm_value_pool_delta()).unwrap_or_else(|_| Amount::zero())
    }

    /// Returns `true` if the Orchard bundle's Halo2 proof has the canonical size for its
    /// action count, or if there is no Orchard bundle.
    ///
    /// A proof that is present but not canonically sized can be padded with arbitrary trailing
    /// data without affecting its validity (GHSA-jfw5-j458-pfv6). Bundles are deserialized
    /// leniently, so this is checked by the verifier rather than during parsing.
    pub fn orchard_proof_size_is_canonical(&self) -> bool {
        self.orchard_bundle()
            .is_none_or(|bundle| proof_size_is_canonical(&bundle))
    }

    /// Returns `true` if the Ironwood bundle's Halo2 proof has the canonical size for its
    /// action count, or if there is no Ironwood bundle.
    ///
    /// See [`Self::orchard_proof_size_is_canonical`]; Ironwood reuses the Orchard circuit, so it
    /// has the same expected proof size.
    pub fn ironwood_proof_size_is_canonical(&self) -> bool {
        self.ironwood_bundle()
            .is_none_or(|bundle| proof_size_is_canonical(&bundle))
    }

    /// Returns `true` if this transaction has shielded inputs.
    pub fn has_shielded_inputs(&self) -> bool {
        self.has_sprout_joinsplit_data()
            || self.sapling_spends_count() > 0
            || [self.orchard_flags(), self.ironwood_flags()]
                .into_iter()
                .flatten()
                .any(|flags| flags.spends_enabled())
    }

    /// Returns `true` if this transaction has shielded outputs.
    pub fn has_shielded_outputs(&self) -> bool {
        self.has_sprout_joinsplit_data()
            || self
                .sapling_bundle()
                .is_some_and(|bundle| bundle.output_count() > 0)
            || [self.orchard_flags(), self.ironwood_flags()]
                .into_iter()
                .flatten()
                .any(|flags| flags.outputs_enabled())
    }

    /// Does this transaction have shielded inputs or outputs?
    pub fn has_shielded_data(&self) -> bool {
        self.has_shielded_inputs() || self.has_shielded_outputs()
    }

    /// Returns `true` if this transaction has a component in `pool`, which a frozen pool forbids.
    ///
    /// # Consensus
    ///
    /// This is the rule of the draft ZIP "Emergency Freeze of Shielded Pools"
    /// (<https://github.com/zcash/zips/pull/1540>), for a pool that is frozen:
    ///
    /// > * If P is the Sapling pool: nSpendsSapling MUST be 0 and nOutputsSapling MUST be 0.
    /// > * If P is the Orchard pool: nActionsOrchard MUST be 0.
    /// > * If P is the Ironwood pool: nActionsIronwood MUST be 0.
    /// > * If ZIP 248 is deployed: in a version 7 transaction, `mValuePoolDeltas`,
    /// >   `mEffectBundles` and `mAuthBundles` MUST NOT contain an entry whose `bundleType` is that
    /// >   of P (`SaplingBundleId`, `OrchardBundleId` or `IronwoodBundleId` respectively), for any
    /// >   `bundleVariant`.
    ///
    /// The counts apply to every transaction version, and are zero when the bundle is absent.
    ///
    /// In a version 7 transaction, a bundle of variant 0 is the pool's bundle here, and parsing
    /// rejects any other variant, so an entry in `mEffectBundles` is a present bundle. An entry in
    /// `mAuthBundles` needs an entry in `mEffectBundles`. Parsing also rejects a zero value pool
    /// delta, so every entry of `mValuePoolDeltas` is in [`Self::v7_value_pool_deltas`]. Earlier
    /// versions don't encode value pool deltas, so they aren't checked for them.
    pub fn uses_shielded_pool(&self, pool: crate::shielded_pool::ShieldedPool) -> bool {
        use crate::shielded_pool::ShieldedPool::*;

        let has_components = match pool {
            Sapling => self.sapling_spends_count() > 0 || self.sapling_outputs().next().is_some(),
            Orchard => self.orchard_actions().next().is_some(),
            Ironwood => self.ironwood_actions().next().is_some(),
        };

        let has_v7_entry = || {
            let has_bundle = match pool {
                Sapling => self.has_sapling_shielded_data(),
                Orchard => self.has_orchard_shielded_data(),
                Ironwood => self.has_ironwood_shielded_data(),
            };

            has_bundle
                || self.v7_value_pool_deltas().is_some_and(|deltas| {
                    deltas
                        .iter()
                        .any(|(bundle_type, _)| *bundle_type == pool.bundle_type())
                })
        };

        has_components || (self.tx_version() == TxVersion::V7 && has_v7_entry())
    }

    /// Returns `true` if this transaction has transparent or shielded inputs.
    pub fn has_transparent_or_shielded_inputs(&self) -> bool {
        self.has_transparent_inputs() || self.has_shielded_inputs()
    }

    /// Returns `true` if this transaction has transparent or shielded outputs.
    pub fn has_transparent_or_shielded_outputs(&self) -> bool {
        self.has_transparent_outputs() || self.has_shielded_outputs()
    }

    /// Returns `true` if the Orchard flags are consistent.
    pub fn has_enough_orchard_flags(&self) -> bool {
        self.orchard_flags()
            .is_none_or(|flags| flags.spends_enabled() || flags.outputs_enabled())
    }

    /// Return the transparent value balance,
    /// the change in the transaction value pool due to transparent inputs and outputs.
    ///
    /// # Panics
    ///
    /// If `outputs` doesn't have the output that a legacy or post-quantum input spends.
    pub fn transparent_value_balance_from_outputs(
        &self,
        outputs: &std::collections::HashMap<transparent::OutPoint, transparent::Output>,
    ) -> Result<ValueBalance<NegativeAllowed>, crate::value_balance::ValueBalanceError> {
        self.transparent_value_balance_with(
            |input| input.value_from_outputs(outputs),
            |outpoint| {
                outputs
                    .get(outpoint)
                    .unwrap_or_else(|| panic!("provided Outputs don't have spent {outpoint:?}"))
                    .value
            },
        )
    }

    /// Computes the transparent balance using borrowed input values: `input_value` for legacy
    /// inputs, and `pq_input_value` for the coin that a post-quantum input spends.
    ///
    /// Post-quantum coins have no value pool of their own. Their inputs and outputs count in the
    /// transparent pool, beside the legacy ones.
    #[allow(clippy::unwrap_in_result)]
    fn transparent_value_balance_with(
        &self,
        input_value: impl Fn(&transparent::Input) -> Amount<NonNegative>,
        pq_input_value: impl Fn(&transparent::OutPoint) -> Amount<NonNegative>,
    ) -> Result<ValueBalance<NegativeAllowed>, crate::value_balance::ValueBalanceError> {
        use crate::amount::Error as AmountError;

        let input_value = self
            .inputs()
            .iter()
            .map(input_value)
            .chain(
                self.pq_spent_outpoints()
                    .map(|outpoint| pq_input_value(&outpoint)),
            )
            .sum::<Result<Amount<NonNegative>, AmountError>>()
            .map_err(crate::value_balance::ValueBalanceError::Transparent)?
            .constrain()
            .expect("conversion from NonNegative to NegativeAllowed is always valid");

        let output_value = self
            .outputs()
            .iter()
            .map(|o| o.value())
            .chain(self.pq_outputs().iter().map(transparent::PqOutput::value))
            .sum::<Result<Amount<NonNegative>, AmountError>>()
            .map_err(crate::value_balance::ValueBalanceError::Transparent)?
            .constrain()
            .expect("conversion from NonNegative to NegativeAllowed is always valid");

        (input_value - output_value)
            .map(ValueBalance::from_transparent_amount)
            .map_err(crate::value_balance::ValueBalanceError::Transparent)
    }

    /// Return the sprout value balance.
    ///
    /// Errors when the aggregate JoinSplit value balance (or any prefix of it, matching the
    /// pre-refactor fold) leaves the valid monetary range. The net-sum bound matches zcashd
    /// from Canopy onward, where `vpub_old` is always zero; pre-Canopy heights are
    /// checkpointed.
    pub fn sprout_value_balance(
        &self,
    ) -> Result<ValueBalance<NegativeAllowed>, crate::value_balance::ValueBalanceError> {
        let total = self
            .sprout_joinsplit_descriptions()
            .try_fold(Amount::<NegativeAllowed>::zero(), |total, js| {
                // The subtraction can't overflow `i64`, each `vpub` is at most `MAX_MONEY`.
                let net =
                    Amount::try_from(sprout_value(js.vpub_new()) - sprout_value(js.vpub_old()))?;
                total + net
            })
            .map_err(crate::value_balance::ValueBalanceError::Sprout)?;

        Ok(ValueBalance::from_sprout_amount(total))
    }

    /// Get the overall value balance using plain or ordered UTXOs, without copying outputs.
    ///
    /// # Panics
    ///
    /// Panics if `utxos` omits the UTXO of a legacy or post-quantum transparent input.
    pub fn value_balance<U: AsRef<transparent::Utxo>>(
        &self,
        utxos: &std::collections::HashMap<transparent::OutPoint, U>,
    ) -> Result<ValueBalance<NegativeAllowed>, crate::value_balance::ValueBalanceError> {
        let transparent = self.transparent_value_balance_with(
            |input| input.value(utxos),
            |outpoint| {
                utxos
                    .get(outpoint)
                    .unwrap_or_else(|| panic!("provided Utxos don't have spent {outpoint:?}"))
                    .as_ref()
                    .output
                    .value()
            },
        )?;
        let sprout = self.sprout_value_balance()?;
        let sapling = self.sapling_value_balance();
        let orchard = self.orchard_value_balance();
        let ironwood = self.ironwood_value_balance();
        let nsm = self.nsm_value_balance();

        transparent + sprout + sapling + orchard + ironwood + nsm
    }

    /// Returns the [`transparent::CoinbaseSpendRestriction`] for this transaction,
    /// assuming it is mined at `spend_height`.
    pub fn coinbase_spend_restriction(
        &self,
        network: &crate::parameters::Network,
        spend_height: block::Height,
    ) -> transparent::CoinbaseSpendRestriction {
        // A post-quantum output is a transparent output, so a coinbase spend into only
        // post-quantum outputs is unshielded.
        if !self.has_transparent_outputs() || network.should_allow_unshielded_coinbase_spends() {
            transparent::CoinbaseSpendRestriction::CheckCoinbaseMaturity { spend_height }
        } else {
            transparent::CoinbaseSpendRestriction::DisallowCoinbaseSpend
        }
    }
}

/// A JoinSplit's `vpub_old` or `vpub_new`, in zatoshis.
fn sprout_value(vpub: u64) -> i64 {
    i64::try_from(vpub).expect("parsing checks that JoinSplit values are in the monetary range")
}

fn orchard_note_commitment(
    action: &zp_tx::bytes::OrchardActionBytes,
) -> ::orchard::note::ExtractedNoteCommitment {
    ::orchard::note::ExtractedNoteCommitment::from_bytes(action.cmx())
        .expect("parsing checks every Orchard and Ironwood note commitment")
}

fn proof_size_is_canonical(bundle: &OrchardBundle<'_>) -> bool {
    bundle.proof().len()
        == crate::orchard::shielded_data::expected_proof_size(bundle.actions().len())
}

impl std::fmt::Display for Transaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut fmter = f.debug_struct("Transaction");

        fmter.field("version", &self.version());

        if let Some(network_upgrade) = self.network_upgrade() {
            fmter.field("network_upgrade", &network_upgrade);
        }

        if let Some(lock_time) = self.lock_time() {
            fmter.field("lock_time", &lock_time);
        }

        if let Some(expiry_height) = self.expiry_height() {
            fmter.field("expiry_height", &expiry_height);
        }

        fmter.field("transparent_inputs", &self.transparent_inputs().len());
        fmter.field("transparent_outputs", &self.output_bytes().len());
        fmter.field("sprout_joinsplits", &self.joinsplit_count());
        fmter.field("sapling_spends", &self.sapling_spends_count());
        fmter.field("sapling_outputs", &self.sapling_outputs().count());
        fmter.field("orchard_actions", &self.orchard_actions().count());
        fmter.field("ironwood_actions", &self.ironwood_actions().count());

        fmter.field("unmined_id", &self.unmined_id());

        fmter.finish()
    }
}

impl From<&Transaction> for Hash {
    fn from(transaction: &Transaction) -> Self {
        transaction.hash()
    }
}

impl From<std::sync::Arc<Transaction>> for Hash {
    fn from(transaction: std::sync::Arc<Transaction>) -> Self {
        transaction.hash()
    }
}

impl From<&Transaction> for UnminedTxId {
    fn from(transaction: &Transaction) -> Self {
        transaction.unmined_id()
    }
}

impl From<std::sync::Arc<Transaction>> for UnminedTxId {
    fn from(transaction: std::sync::Arc<Transaction>) -> Self {
        transaction.unmined_id()
    }
}

impl TryFrom<&Transaction> for AuthDigest {
    type Error = &'static str;

    /// Computes the authorizing data commitment for a transaction.
    ///
    /// Returns an error if passed a pre-V5 transaction (which has no auth digest).
    fn try_from(transaction: &Transaction) -> Result<Self, Self::Error> {
        transaction
            .auth_digest()
            .ok_or("pre-V5 transactions do not have an auth digest")
    }
}

impl TryFrom<zp_tx::CompressedTransaction> for Transaction {
    type Error = SerializationError;

    /// Runs the parse-time checks, as deserializing the same encoding does.
    fn try_from(transaction: zp_tx::CompressedTransaction) -> Result<Self, Self::Error> {
        check(transaction)
    }
}

impl crate::serialization::ZcashSerialize for Transaction {
    fn zcash_serialize<W: std::io::Write>(&self, writer: W) -> Result<(), std::io::Error> {
        self.0.write(writer)
    }
}

impl crate::serialization::ZcashSerialize for zp_tx::Transaction {
    fn zcash_serialize<W: std::io::Write>(&self, writer: W) -> Result<(), std::io::Error> {
        self.write(writer)
    }
}

impl crate::serialization::ZcashDeserializeWithContext<zcash_protocol::consensus::BranchId>
    for Transaction
{
    /// Deserialize a transaction.
    ///
    /// Same as [`Transaction::zcash_deserialize`](crate::serialization::ZcashDeserialize::zcash_deserialize):
    /// the encoding is kept as it is, and a V1-V4 transaction doesn't encode a branch ID to store.
    fn zcash_deserialize_with_context<R: std::io::Read>(
        reader: R,
        _branch_id: &zcash_protocol::consensus::BranchId,
    ) -> Result<Self, SerializationError> {
        deserialize_and_check(reader)
    }
}

impl crate::serialization::ZcashDeserialize for Transaction {
    /// Deserialize a transaction, without curve arithmetic.
    ///
    /// Runs the parse-time consensus checks. Point rules are left to
    /// [`Transaction::decompress`].
    fn zcash_deserialize<R: std::io::Read>(reader: R) -> Result<Self, SerializationError> {
        deserialize_and_check(reader)
    }
}

/// Reads the bytes of a V7 transaction ([ZIP 248]) that follow its `header`, and returns all of
/// its bytes.
///
/// A map with more entries than there are registered bundle types can't be valid, and parsing
/// many unregistered bundles is slow, so such a map is rejected before its entries are read.
///
/// [ZIP 248]: https://zips.z.cash/zip-0248
fn read_v7_bytes<R: std::io::Read>(
    header: [u8; 4],
    mut reader: R,
) -> Result<Vec<u8>, SerializationError> {
    use std::io::Read as _;

    use crate::serialization::{CompactSizeMessage, ZcashDeserialize as _, ZcashSerialize as _};

    /// The number of bundle types in the ZIP 248 registry.
    const BUNDLE_TYPES: usize = 7;

    let mut bytes = header.to_vec();

    // `read_to_end` grows the buffer as bytes arrive, so a claimed length allocates nothing.
    let copy = |reader: &mut R, bytes: &mut Vec<u8>, len: usize| {
        let copied = reader.by_ref().take(len as u64).read_to_end(bytes)?;
        if copied < len {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
        }
        Ok(())
    };
    let copy_compact_size = |reader: &mut R, bytes: &mut Vec<u8>| {
        let size = CompactSizeMessage::zcash_deserialize(reader)?;
        size.zcash_serialize(bytes)?;
        Ok::<usize, SerializationError>(size.into())
    };

    // nVersionGroupId, nConsensusBranchId, nExpiryHeight
    copy(&mut reader, &mut bytes, 12)?;

    for is_delta_map in [true, false, false] {
        let entries = copy_compact_size(&mut reader, &mut bytes)?;
        if entries > BUNDLE_TYPES {
            return Err(SerializationError::Parse(
                "v7 transaction has too many bundles",
            ));
        }
        for _ in 0..entries {
            copy_compact_size(&mut reader, &mut bytes)?; // bundleType
            copy_compact_size(&mut reader, &mut bytes)?; // bundleVariant
            let len = if is_delta_map {
                8
            } else {
                copy_compact_size(&mut reader, &mut bytes)?
            };
            copy(&mut reader, &mut bytes, len)?;
        }
    }

    Ok(bytes)
}

/// Parses a transaction and runs the parse-time checks. Both deserialization impls go through
/// this function, so a transaction cannot reach a [`Transaction`] value without passing them.
fn deserialize_and_check<R: std::io::Read>(reader: R) -> Result<Transaction, SerializationError> {
    use std::io::Read as _;

    /// The header of a V7 transaction: version 7 with the `fOverwintered` bit set.
    const V7_HEADER: [u8; 4] = 0x8000_0007_u32.to_le_bytes();

    // Limit to MAX_BLOCK_BYTES: a transaction larger than a block is always invalid.
    let mut limited = reader.take(crate::block::MAX_BLOCK_BYTES);

    let mut header = [0u8; 4];
    limited.read_exact(&mut header)?;
    let inner = if header == V7_HEADER {
        zp_tx::CompressedTransaction::read(&read_v7_bytes(header, limited)?[..])?
    } else {
        zp_tx::CompressedTransaction::read((&header[..]).chain(limited))?
    };

    check(inner)
}

/// Runs the parse-time checks on a transaction's encoding.
///
/// - Zebra's own parse-time consensus rules
/// - What the typed `zcash_primitives` parse rejects, except point rules (no curve arithmetic)
/// - Establishes every invariant the accessors of [`Transaction`] `expect`
fn check(inner: zp_tx::CompressedTransaction) -> Result<Transaction, SerializationError> {
    let parse = SerializationError::Parse;
    let version = inner.version();
    let body = inner.body();

    let branch_id = inner.consensus_branch_id();
    if inner.raw_consensus_branch_id().is_some() && branch_id.is_none() {
        return Err(parse("unknown consensus branch ID"));
    }
    let network_upgrade = branch_id.and_then(compat::branch_id_to_network_upgrade);

    // # Consensus
    //
    // > [NU5 onward] If effectiveVersion ≥ 5, the nConsensusBranchId field MUST match the
    // > consensus branch ID used for SIGHASH transaction hashes, as specified in [ZIP-244].
    //
    // <https://zips.z.cash/protocol/protocol.pdf#txnconsensus>
    //
    // > CONSENSUS_BRANCH_ID is the 4-byte little-endian encoding of the consensus branch ID
    // > for the epoch of the block containing the transaction.
    //
    // <https://zips.z.cash/zip-0244#txid-digest>
    //
    // ZIP 229 introduces V6 at NU6.3, replacing the pre-NU6.3 version restriction with:
    //
    // > [NU6.3 onward] The transaction version number MUST be 4 or 5 or 6.
    //
    // <https://zips.z.cash/zip-0229#consensus-rules>
    //
    // Together, these rules exclude pre-NU6.3 branch IDs from V6 transactions.
    // Older branch IDs select Orchard bundle versions that the V6 format can't encode.
    if version == TxVersion::V6
        && network_upgrade.is_none_or(|network_upgrade| network_upgrade < NetworkUpgrade::Nu6_3)
    {
        return Err(parse(
            "v6 transaction must have a NU6.3 or later consensus branch ID",
        ));
    }

    // V7 is introduced at NU8, so the same rules exclude earlier branch IDs.
    if version == TxVersion::V7
        && network_upgrade.is_none_or(|network_upgrade| network_upgrade < NetworkUpgrade::Nu8)
    {
        return Err(parse(
            "v7 transaction must have a NU8 or later consensus branch ID",
        ));
    }

    if let Some(body) = body.as_v7() {
        check_v7(body)?;
    }

    let transaction = Transaction(inner);

    for output in transaction.output_bytes() {
        compat::output_from_bytes(output)?;
    }

    // Validate coinbase inputs: the script length must be in bounds and the height
    // encoding must parse correctly. zcash_primitives accepts raw bytes without
    // validating either, so we validate explicitly here to preserve Zebra's
    // parse-time checks.
    for input in transaction.transparent_inputs() {
        compat::input_from_bytes(input)?;
    }

    for joinsplit in transaction.sprout_joinsplit_descriptions() {
        for vpub in [joinsplit.vpub_old(), joinsplit.vpub_new()] {
            Amount::<NonNegative>::try_from(vpub)
                .map_err(|_| parse("JoinSplit value out of range"))?;
        }
    }

    let sapling = SaplingBundle::new(transaction.0.body()).map_err(malformed)?;
    if let Some(sapling) = &sapling {
        sapling.check().map_err(malformed)?;
    }
    for pool in [
        ::orchard::ValuePool::Orchard,
        ::orchard::ValuePool::Ironwood,
    ] {
        if let Some(bundle) =
            OrchardBundle::new(transaction.0.body(), branch_id, pool).map_err(malformed)?
        {
            bundle.check().map_err(malformed)?;
        }
    }

    // # Consensus
    //
    // > A coinbase transaction MUST NOT have any Spend descriptions.
    //
    // <https://zips.z.cash/protocol/protocol.pdf#txnconsensus>
    //
    // `zcash_primitives` does not enforce this while parsing, so it is checked here to keep
    // Zebra's parse-time rejection (GHSA-rgwx-8r98-p34c). Upstream decodes spend descriptions
    // one at a time rather than pre-allocating from the claimed count, so a rejected
    // transaction cannot force an outsized allocation before reaching this check.
    if transaction.is_coinbase() && sapling.is_some_and(|sapling| sapling.spend_count() > 0) {
        return Err(parse("coinbase transaction must not have Sapling spends"));
    }

    Ok(transaction)
}

/// The error of an encoding that the typed `zcash_primitives` parse rejects as invalid data.
fn malformed(message: bundles::Malformed) -> SerializationError {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message).into()
}

/// The parse-time checks of a V7 transaction's bundle maps.
fn check_v7(body: &V7TransactionBodyBytes) -> Result<(), SerializationError> {
    let parse = SerializationError::Parse;
    const UNSUPPORTED: &str = "v7 transaction has an unsupported bundle or sighash version";

    // `zcash_primitives` reads bundles and signatures of an unknown kind, but the typed
    // transaction can't hold them. They are invalid until a network upgrade defines them.
    if body.opaque_effect_bundles().next().is_some() || body.opaque_auth_bundles().next().is_some()
    {
        return Err(parse(UNSUPPORTED));
    }
    bundles::check_v7_sighash_info(body).map_err(parse)?;

    if body
        .auth_bundles()
        .iter()
        .any(|auth| auth.bundle_type() == BundleType::COINBASE)
    {
        return Err(parse("v7 coinbase bundle has authorizing data"));
    }

    body.to_value_pool_deltas()
        .map_err(|_| parse("v7 value pool delta out of range"))?;
    if let Some(coinbase) = body.coinbase() {
        coinbase.to_coinbase_bundle()?;
    }

    if let Some(effects) = body.transparent() {
        let (inputs, pq_inputs) = (effects.inputs().len(), effects.pq_inputs().len());
        let auth_counts = body
            .transparent_auth()
            .map(|auth| (auth.inputs().len(), auth.pq_inputs().len()));
        // Authorizing data exactly when there are inputs, one entry per input.
        if auth_counts != (inputs + pq_inputs > 0).then_some((inputs, pq_inputs)) {
            return Err(parse(
                "v7 transparent authorizing data does not match its inputs",
            ));
        }

        if effects
            .pq_inputs()
            .iter()
            .any(|input| compat::is_null_prevout(input.prevout()))
        {
            return Err(parse("v7 post-quantum input has a null prevout"));
        }
        for output in effects.pq_outputs() {
            zcash_transparent::bundle::pq::Output::<zcash_protocol::value::Zatoshis>::try_from(
                output.clone(),
            )?;
        }
    } else if body.transparent_auth().is_some() {
        return Err(parse(
            "v7 transparent authorizing data does not match its inputs",
        ));
    }

    Ok(())
}

// Human-readable Serialize for tests and snapshots.
// Produces structured output matching the old Transaction enum format
// so that RON snapshot tests remain human-readable.
#[cfg(any(test, feature = "proptest-impl"))]
impl serde::Serialize for Transaction {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStructVariant;

        let version = self.version();
        // The field counts match the variants of the `Transaction` enum this output mirrors,
        // so V6 must be named and counted separately from V5: it has its own Ironwood bundle.
        let (variant_name, field_count) = match version {
            1 => ("V1", 3),
            2 => ("V2", 4),
            3 => ("V3", 5),
            4 => ("V4", 6),
            5 => ("V5", 7),
            _ => ("V6", 8),
        };

        let mut sv = serializer.serialize_struct_variant(
            "Transaction",
            version.saturating_sub(1),
            variant_name,
            field_count,
        )?;

        // V5+ has network_upgrade as the first field (unwrap since V5 always has one)
        if version >= 5 {
            let nu = self
                .network_upgrade()
                .unwrap_or(crate::parameters::NetworkUpgrade::Nu5);
            sv.serialize_field("network_upgrade", &nu)?;
        }

        sv.serialize_field("lock_time", &compat::u32_to_lock_time(self.0.lock_time()))?;

        // V3+ has expiry_height (use Height(0) when nExpiryHeight == 0, matching old format)
        if version >= 3 {
            let eh =
                compat::block_height_to_height(self.0.expiry_height()).unwrap_or(block::Height(0));
            sv.serialize_field("expiry_height", &eh)?;
        }

        sv.serialize_field("inputs", &self.inputs())?;
        sv.serialize_field("outputs", &self.outputs())?;

        if (2..=4).contains(&version) {
            let has_joinsplit = self.has_sprout_joinsplit_data();
            sv.serialize_field::<Option<()>>(
                "joinsplit_data",
                if has_joinsplit { &Some(()) } else { &None },
            )?;
        }

        if version >= 4 {
            let has_sapling = self.has_sapling_shielded_data();
            sv.serialize_field::<Option<()>>(
                "sapling_shielded_data",
                if has_sapling { &Some(()) } else { &None },
            )?;
        }

        if version >= 5 {
            let has_orchard = self.has_orchard_shielded_data();
            sv.serialize_field::<Option<()>>(
                "orchard_shielded_data",
                if has_orchard { &Some(()) } else { &None },
            )?;
        }

        if version >= 6 {
            let has_ironwood = self.has_ironwood_shielded_data();
            sv.serialize_field::<Option<()>>(
                "ironwood_shielded_data",
                if has_ironwood { &Some(()) } else { &None },
            )?;
        }

        sv.end()
    }
}

#[cfg(any(test, feature = "proptest-impl"))]
impl Transaction {
    /// Compresses transaction data, for tests.
    ///
    /// Skips the parse-time checks, so tests can build what parsing rejects. The accessors of
    /// such a transaction can panic.
    pub(crate) fn from_data(data: zp_tx::TransactionData<zp_tx::Authorized>) -> Self {
        let transaction = data.freeze().expect("test transaction data has a txid");
        Self(
            transaction
                .compress()
                .expect("test transaction data has an encoding"),
        )
    }

    /// The typed transaction data of a transaction with valid points, for tests.
    pub(crate) fn data(&self) -> zp_tx::TransactionData<zp_tx::Authorized> {
        self.decompress()
            .expect("test transactions have valid points")
            .into_data()
    }

    /// Build a V1 transaction from transparent components. Used in tests.
    pub fn test_v1(
        inputs: Vec<transparent::Input>,
        outputs: Vec<transparent::Output>,
        lock_time: LockTime,
    ) -> Self {
        Self::build_transparent(
            zcash_primitives::transaction::TxVersion::Sprout(1),
            zcash_protocol::consensus::BranchId::Sprout,
            compat::lock_time_to_u32(&lock_time),
            zcash_protocol::consensus::BlockHeight::from_u32(0),
            inputs,
            outputs,
        )
    }

    /// Build a V2 transaction from transparent components. Used in tests.
    pub fn test_v2(
        inputs: Vec<transparent::Input>,
        outputs: Vec<transparent::Output>,
        lock_time: LockTime,
    ) -> Self {
        Self::build_transparent(
            zcash_primitives::transaction::TxVersion::Sprout(2),
            zcash_protocol::consensus::BranchId::Sprout,
            compat::lock_time_to_u32(&lock_time),
            zcash_protocol::consensus::BlockHeight::from_u32(0),
            inputs,
            outputs,
        )
    }

    /// Build a V3 (Overwinter) transaction from transparent components. Used in tests.
    pub fn test_v3(
        inputs: Vec<transparent::Input>,
        outputs: Vec<transparent::Output>,
        lock_time: LockTime,
        expiry_height: block::Height,
    ) -> Self {
        Self::build_transparent(
            zcash_primitives::transaction::TxVersion::V3,
            zcash_protocol::consensus::BranchId::Overwinter,
            compat::lock_time_to_u32(&lock_time),
            compat::height_to_block_height(expiry_height),
            inputs,
            outputs,
        )
    }

    /// Build a V4 (Sapling) transaction from transparent components. Used in tests.
    pub fn test_v4(
        inputs: Vec<transparent::Input>,
        outputs: Vec<transparent::Output>,
        lock_time: LockTime,
        expiry_height: block::Height,
    ) -> Self {
        Self::build_transparent(
            zcash_primitives::transaction::TxVersion::V4,
            zcash_protocol::consensus::BranchId::Canopy,
            compat::lock_time_to_u32(&lock_time),
            compat::height_to_block_height(expiry_height),
            inputs,
            outputs,
        )
    }

    /// Build a V5 (NU5) transaction from transparent components. Used in tests.
    pub fn test_v5(
        network_upgrade: crate::parameters::NetworkUpgrade,
        inputs: Vec<transparent::Input>,
        outputs: Vec<transparent::Output>,
        lock_time: LockTime,
        expiry_height: block::Height,
    ) -> Self {
        let branch_id = network_upgrade
            .branch_id()
            .and_then(|cbid| zcash_protocol::consensus::BranchId::try_from(cbid).ok())
            .expect("the test transaction upgrade has a supported consensus branch ID");
        Self::build_transparent(
            zcash_primitives::transaction::TxVersion::V5,
            branch_id,
            compat::lock_time_to_u32(&lock_time),
            compat::height_to_block_height(expiry_height),
            inputs,
            outputs,
        )
    }

    /// Build a transparent-only V6 transaction, for tests.
    pub fn test_v6(
        network_upgrade: crate::parameters::NetworkUpgrade,
        inputs: Vec<transparent::Input>,
        outputs: Vec<transparent::Output>,
        lock_time: LockTime,
        expiry_height: block::Height,
    ) -> Self {
        let branch_id = network_upgrade
            .branch_id()
            .and_then(|cbid| zcash_protocol::consensus::BranchId::try_from(cbid).ok())
            .expect("the test transaction upgrade has a supported consensus branch ID");
        Self::build_transparent(
            zcash_primitives::transaction::TxVersion::V6,
            branch_id,
            compat::lock_time_to_u32(&lock_time),
            compat::height_to_block_height(expiry_height),
            inputs,
            outputs,
        )
    }

    /// Build a transparent-only V7 transaction with legacy and post-quantum inputs and outputs,
    /// for tests.
    ///
    /// The transaction states no value pool deltas, so it is well formed but not balanced.
    pub fn test_v7(
        inputs: Vec<transparent::Input>,
        outputs: Vec<transparent::Output>,
        pq_inputs: Vec<transparent::PqInput>,
        pq_outputs: Vec<transparent::PqOutput>,
        lock_time: LockTime,
        expiry_height: block::Height,
    ) -> Self {
        let transparent_bundle = zcash_transparent::bundle::Bundle::from_parts(
            inputs.iter().map(compat::input_to_txin).collect(),
            outputs.iter().map(compat::output_to_txout).collect(),
            pq_inputs
                .iter()
                .map(|input| {
                    input
                        .try_into()
                        .expect("test inputs never spend the null outpoint")
                })
                .collect(),
            pq_outputs
                .into_iter()
                .map(|output| output.try_into().expect("test outputs have a defined lock"))
                .collect(),
            zcash_transparent::bundle::Authorized,
        );
        let tx_data = zp_tx::TransactionData::from_parts_with_value_pool_deltas(
            zp_tx::TxVersion::V7,
            zcash_protocol::consensus::BranchId::Nu8,
            compat::lock_time_to_u32(&lock_time),
            compat::height_to_block_height(expiry_height),
            Default::default(),
            (!transparent_bundle.is_empty()).then_some(transparent_bundle),
            None,
            None,
            None,
            None,
            None,
            Default::default(),
        )
        .expect("a transparent-only V7 transaction has no conflicting bundles");

        Self::from_data(tx_data)
    }

    fn build_transparent(
        version: zcash_primitives::transaction::TxVersion,
        branch_id: zcash_protocol::consensus::BranchId,
        lock_time: u32,
        expiry_height: zcash_protocol::consensus::BlockHeight,
        inputs: Vec<transparent::Input>,
        outputs: Vec<transparent::Output>,
    ) -> Self {
        let tx_data = zp_tx::TransactionData::from_parts(
            version,
            branch_id,
            lock_time,
            expiry_height,
            Self::transparent_bundle_from(inputs, outputs),
            None,
            None,
            None,
        )
        .expect("not a v7 transaction");
        Self::from_data(tx_data)
    }

    /// Build a V5 transaction with an Orchard bundle, for tests.
    ///
    /// The bundle must have been constructed for [`orchard::bundle::BundleVersion::orchard_v2`]
    /// or [`orchard::bundle::BundleVersion::orchard_v3`], matching `network_upgrade`.
    pub fn test_v5_with_orchard(
        network_upgrade: crate::parameters::NetworkUpgrade,
        inputs: Vec<transparent::Input>,
        outputs: Vec<transparent::Output>,
        lock_time: LockTime,
        expiry_height: block::Height,
        orchard_bundle: Option<compat::OrchardBundle>,
    ) -> Self {
        let branch_id = network_upgrade
            .branch_id()
            .and_then(|cbid| zcash_protocol::consensus::BranchId::try_from(cbid).ok())
            .expect("the test transaction upgrade has a supported consensus branch ID");

        let tx_data = zp_tx::TransactionData::from_parts(
            zp_tx::TxVersion::V5,
            branch_id,
            compat::lock_time_to_u32(&lock_time),
            compat::height_to_block_height(expiry_height),
            Self::transparent_bundle_from(inputs, outputs),
            None,
            None,
            orchard_bundle,
        )
        .expect("not a v7 transaction");

        Self::from_data(tx_data)
    }

    /// Build a V6 transaction with Orchard and Ironwood bundles, for tests.
    ///
    /// `orchard_bundle` must have been constructed for
    /// [`orchard::bundle::BundleVersion::orchard_v3`] and `ironwood_bundle` for
    /// [`orchard::bundle::BundleVersion::ironwood_v3`]; the two slots are not interchangeable.
    pub fn test_v6_with_bundles(
        network_upgrade: crate::parameters::NetworkUpgrade,
        inputs: Vec<transparent::Input>,
        outputs: Vec<transparent::Output>,
        lock_time: LockTime,
        expiry_height: block::Height,
        orchard_bundle: Option<compat::OrchardBundle>,
        ironwood_bundle: Option<compat::OrchardBundle>,
    ) -> Self {
        let branch_id = network_upgrade
            .branch_id()
            .and_then(|cbid| zcash_protocol::consensus::BranchId::try_from(cbid).ok())
            .expect("the test transaction upgrade has a supported consensus branch ID");

        let tx_data = zp_tx::TransactionData::from_parts_v6(
            branch_id,
            compat::lock_time_to_u32(&lock_time),
            compat::height_to_block_height(expiry_height),
            Self::transparent_bundle_from(inputs, outputs),
            None,
            orchard_bundle,
            ironwood_bundle,
        );

        Self::from_data(tx_data)
    }

    /// Converts Zebra transparent inputs and outputs into a librustzcash bundle,
    /// returning `None` if both are empty.
    fn transparent_bundle_from(
        inputs: Vec<transparent::Input>,
        outputs: Vec<transparent::Output>,
    ) -> Option<compat::TransparentBundle> {
        let vin: Vec<_> = inputs.iter().map(compat::input_to_txin).collect();
        let vout: Vec<_> = outputs.iter().map(compat::output_to_txout).collect();

        (!vin.is_empty() || !vout.is_empty()).then_some(
            zcash_transparent::bundle::Bundle::from_legacy_parts(
                vin,
                vout,
                zcash_transparent::bundle::Authorized,
            ),
        )
    }

    /// Rebuild this transaction with new transparent inputs.
    ///
    /// Keeps the post-quantum inputs and outputs.
    ///
    /// Drops the transparent bundle if it ends up with no inputs and no outputs, because
    /// librustzcash hashes an empty bundle differently from an absent one, and the
    /// serialized transaction always parses as absent. This keeps the v5 and v6 txid
    /// matching the one parsed from the serialized transaction.
    pub fn with_transparent_inputs(self, inputs: Vec<transparent::Input>) -> Self {
        let vin: Vec<_> = inputs.iter().map(compat::input_to_txin).collect();
        self.rebuild(|parts| {
            let (vout, pq_inputs, pq_outputs) = parts
                .transparent
                .take()
                .map(|b| {
                    (
                        b.vout().to_vec(),
                        b.pq_inputs().to_vec(),
                        b.pq_outputs().to_vec(),
                    )
                })
                .unwrap_or_default();
            let transparent_bundle = zcash_transparent::bundle::Bundle::from_parts(
                vin,
                vout,
                pq_inputs,
                pq_outputs,
                zcash_transparent::bundle::Authorized,
            );
            parts.transparent = (!transparent_bundle.is_empty()).then_some(transparent_bundle);
        })
    }

    /// Rebuild this transaction with new transparent outputs.
    ///
    /// Keeps the post-quantum inputs and outputs.
    pub fn with_transparent_outputs(self, outputs: Vec<transparent::Output>) -> Self {
        let vout: Vec<_> = outputs.iter().map(compat::output_to_txout).collect();
        self.rebuild(|parts| {
            let (vin, pq_inputs, pq_outputs) = parts
                .transparent
                .take()
                .map(|b| {
                    (
                        b.vin().to_vec(),
                        b.pq_inputs().to_vec(),
                        b.pq_outputs().to_vec(),
                    )
                })
                .unwrap_or_default();
            let transparent_bundle = zcash_transparent::bundle::Bundle::from_parts(
                vin,
                vout,
                pq_inputs,
                pq_outputs,
                zcash_transparent::bundle::Authorized,
            );
            parts.transparent = (!transparent_bundle.is_empty()).then_some(transparent_bundle);
        })
    }

    /// Rebuild this transaction with some of its parts replaced (recomputes txid).
    ///
    /// - V7 keeps its stated value pool deltas ([`compat::rebuild_transaction_data`])
    fn rebuild(&self, replace: impl FnOnce(&mut compat::TransactionParts)) -> Self {
        let data = self.data();
        let mut parts = compat::TransactionParts {
            branch_id: data.consensus_branch_id(),
            expiry_height: data.expiry_height(),
            transparent: data.transparent_bundle().cloned(),
            sapling: data.sapling_bundle().cloned(),
            orchard: data.orchard_bundle().cloned(),
        };
        replace(&mut parts);

        Self::from_data(compat::rebuild_transaction_data(
            &data,
            parts.branch_id,
            parts.expiry_height,
            parts.transparent,
            parts.sapling,
            parts.orchard,
        ))
    }

    /// Rebuild this transaction with a different expiry height (recomputes txid).
    pub fn set_expiry_height(&mut self, height: block::Height) {
        *self = self.rebuild(|parts| parts.expiry_height = compat::height_to_block_height(height));
    }

    /// Rebuild this transaction with a different network upgrade / branch ID (recomputes txid).
    pub fn set_network_upgrade(&mut self, nu: NetworkUpgrade) {
        let branch_id = nu
            .branch_id()
            .and_then(|cbid| zcash_protocol::consensus::BranchId::try_from(cbid).ok())
            .expect("network upgrade must have a valid branch ID");
        *self = self.rebuild(|parts| parts.branch_id = branch_id);
    }

    /// Replace all transparent outputs (recomputes txid).
    pub fn set_outputs(&mut self, outputs: Vec<transparent::Output>) {
        *self = self.clone().with_transparent_outputs(outputs);
    }

    /// Rebuild this transaction with a replaced Orchard bundle (recomputes txid).
    ///
    /// Test helper for synthesizing transactions with malformed orchard data
    /// (e.g. duplicated actions) that would otherwise be unreachable through
    /// normal construction paths.
    pub fn with_orchard_bundle(self, bundle: Option<compat::OrchardBundle>) -> Self {
        self.rebuild(|parts| parts.orchard = bundle)
    }

    /// Rebuild this transaction with a replaced Sapling bundle (recomputes txid).
    ///
    /// Test helper for synthesizing transactions with Sapling components that the test vectors
    /// don't have.
    #[cfg(any(test, feature = "proptest-impl"))]
    pub fn with_sapling_bundle(self, bundle: Option<compat::SaplingBundle>) -> Self {
        self.rebuild(|parts| parts.sapling = bundle)
    }

    /// Build a V4 transaction with optional JoinSplit data via byte-level serialization.
    ///
    /// Transparent inputs/outputs and sapling shielded data are empty.
    /// Used by tests that need V4 transactions with sprout data.
    pub fn test_v4_with_joinsplit_data(
        joinsplit_data: Option<&JoinSplitData<crate::primitives::Groth16Proof>>,
    ) -> Self {
        use crate::serialization::{ZcashDeserialize, ZcashSerialize};

        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x8000_0004u32.to_le_bytes()); // V4 overwintered
        bytes.extend_from_slice(&0x892F_2085u32.to_le_bytes()); // Sapling versionGroupId
        bytes.push(0x00); // nTransparentInputs
        bytes.push(0x00); // nTransparentOutputs
        bytes.extend_from_slice(&500_000_000u32.to_le_bytes()); // nLockTime
        bytes.extend_from_slice(&0u32.to_le_bytes()); // nExpiryHeight
        bytes.extend_from_slice(&0i64.to_le_bytes()); // valueBalanceSapling
        bytes.push(0x00); // nSpendsSapling
        bytes.push(0x00); // nOutputsSapling
        if let Some(jsd) = joinsplit_data {
            jsd.zcash_serialize(&mut bytes)
                .expect("joinsplit_data serialization should succeed");
        } else {
            bytes.push(0x00); // nJoinSplits
        }
        Transaction::zcash_deserialize(bytes.as_slice())
            .expect("manually constructed V4 transaction should deserialize")
    }
}
