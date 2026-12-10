//! Shielded bundles read from a transaction's wire bytes.
//!
//! - One view per pool, same shape across the v4, v5/v6 and v7 layouts
//! - Curve points stay 32-byte encodings (checked by `Transaction::decompress`)
//! - Views built once at parse (`check`), so later construction can't fail

use zcash_primitives::transaction::{
    bytes::{
        BundleType, OrchardActionBytes, OrchardSignatureBytes, SaplingBundleBytes, SighashInfo,
        TransactionBodyBytes, V4SaplingBundleBytes, V7OrchardAuthBytes, V7OrchardBundleBytes,
        V7SaplingAuthBytes, V7SaplingBundleBytes, V7TransactionBodyBytes,
    },
    components::orchard::bundle_version_for_branch,
};
use zcash_protocol::consensus::BranchId;

use crate::amount::{Amount, NegativeAllowed};

/// Reason for `SerializationError::Parse` (fields don't correspond or are out of range)
pub(super) type Malformed = &'static str;

fn value_balance(raw: i64) -> Result<Amount<NegativeAllowed>, Malformed> {
    Amount::try_from(raw).map_err(|_| "shielded value balance out of range")
}

/// Sapling spend description, authorizing data included
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug)]
pub struct SaplingSpend<'a> {
    pub cv: &'a [u8; 32],
    pub anchor: &'a [u8; 32],
    pub nullifier: &'a [u8; 32],
    pub rk: &'a [u8; 32],
    pub zkproof: &'a [u8; 192],
    pub spend_auth_sig: &'a [u8; 64],
}

/// Sapling output description, proof included
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug)]
pub struct SaplingOutput<'a> {
    pub cv: &'a [u8; 32],
    pub cmu: &'a [u8; 32],
    pub ephemeral_key: &'a [u8; 32],
    pub enc_ciphertext: &'a [u8; 580],
    pub out_ciphertext: &'a [u8; 80],
    pub zkproof: &'a [u8; 192],
}

#[derive(Clone, Copy, Debug)]
enum SaplingLayout<'a> {
    V4(&'a V4SaplingBundleBytes),
    V5(&'a SaplingBundleBytes),
    V7(&'a V7SaplingBundleBytes, &'a V7SaplingAuthBytes),
}

/// Non-empty Sapling bundle of a transaction
#[derive(Clone, Copy, Debug)]
pub struct SaplingBundle<'a> {
    layout: SaplingLayout<'a>,
    shared_anchor: Option<&'a [u8; 32]>,
    value_balance: Amount<NegativeAllowed>,
    binding_sig: &'a [u8; 64],
}

impl<'a> SaplingBundle<'a> {
    /// `None` = no spends and no outputs, the absent bundle of every layout
    pub(super) fn new(body: &'a TransactionBodyBytes) -> Result<Option<Self>, Malformed> {
        const NO_BINDING_SIG: Malformed = "Sapling bundle has no binding signature";
        const MISMATCH: Malformed = "Sapling authorizing fields do not match its descriptions";

        match body {
            TransactionBodyBytes::Legacy(body) => {
                let Some(bundle) = body.sapling() else {
                    return Ok(None);
                };
                let value_balance = value_balance(bundle.value_balance())?;
                if bundle.is_empty() {
                    return if bundle.value_balance() == 0 {
                        Ok(None)
                    } else {
                        Err("empty Sapling bundle has a value balance")
                    };
                }

                Ok(Some(Self {
                    layout: SaplingLayout::V4(bundle),
                    shared_anchor: None,
                    value_balance,
                    binding_sig: body.sapling_binding_sig().ok_or(NO_BINDING_SIG)?,
                }))
            }
            TransactionBodyBytes::V5(body) => Self::v5(body.sapling()),
            TransactionBodyBytes::V6(body) => Self::v5(body.sapling()),
            TransactionBodyBytes::V7(body) => {
                let Some(effects) = body.sapling() else {
                    return Ok(None);
                };
                let auth = body
                    .sapling_auth()
                    .ok_or("v7 Sapling bundle has no authorizing data")?;
                let (spends, outputs) = (effects.spends().len(), effects.outputs().len());
                if auth.spend_proofs().len() != spends
                    || auth.spend_auth_sigs().len() != spends
                    || auth.output_proofs().len() != outputs
                    || auth.anchor().is_some() != (spends > 0)
                {
                    return Err(MISMATCH);
                }

                Ok(Some(Self {
                    layout: SaplingLayout::V7(effects, auth),
                    shared_anchor: auth.anchor(),
                    value_balance: value_balance(
                        body.zec_value_pool_delta(BundleType::SAPLING).unwrap_or(0),
                    )?,
                    binding_sig: auth.binding_sig().ok_or(NO_BINDING_SIG)?.signature(),
                }))
            }
        }
    }

    fn v5(bundle: Option<&'a SaplingBundleBytes>) -> Result<Option<Self>, Malformed> {
        let Some(bundle) = bundle else {
            return Ok(None);
        };
        let (spends, outputs) = (bundle.spends().len(), bundle.outputs().len());
        if bundle.spend_proofs().len() != spends
            || bundle.spend_auth_sigs().len() != spends
            || bundle.output_proofs().len() != outputs
            || bundle.anchor().is_some() != (spends > 0)
        {
            return Err("Sapling authorizing fields do not match its descriptions");
        }

        Ok(Some(Self {
            layout: SaplingLayout::V5(bundle),
            shared_anchor: bundle.anchor(),
            value_balance: value_balance(bundle.value_balance())?,
            binding_sig: bundle
                .binding_sig()
                .ok_or("Sapling bundle has no binding signature")?,
        }))
    }

    /// Field elements `zcash_primitives` rejects at parse: `cmu` and anchors must be canonical
    pub(super) fn check(&self) -> Result<(), Malformed> {
        let canonical = |bytes: &[u8; 32]| bool::from(jubjub::Base::from_bytes(bytes).is_some());

        if self.outputs().all(|output| canonical(output.cmu))
            && self.spends().all(|spend| canonical(spend.anchor))
        {
            Ok(())
        } else {
            Err("Sapling note commitment or anchor is not canonical")
        }
    }

    /// Number of spend descriptions
    pub fn spend_count(&self) -> usize {
        match self.layout {
            SaplingLayout::V4(bundle) => bundle.spends().len(),
            SaplingLayout::V5(bundle) => bundle.spends().len(),
            SaplingLayout::V7(effects, _) => effects.spends().len(),
        }
    }

    /// Number of output descriptions
    pub fn output_count(&self) -> usize {
        match self.layout {
            SaplingLayout::V4(bundle) => bundle.outputs().len(),
            SaplingLayout::V5(bundle) => bundle.outputs().len(),
            SaplingLayout::V7(effects, _) => effects.outputs().len(),
        }
    }

    /// Spend descriptions, in transaction order
    pub fn spends(&self) -> impl ExactSizeIterator<Item = SaplingSpend<'a>> + 'a {
        let (layout, shared_anchor) = (self.layout, self.shared_anchor);

        (0..self.spend_count()).map(move |index| {
            // `new` checked: one proof & signature per spend, shared anchor iff any spend
            let shared_anchor = || shared_anchor.expect("checked by SaplingBundle::new");
            match layout {
                SaplingLayout::V4(bundle) => {
                    let spend = &bundle.spends()[index];
                    SaplingSpend {
                        cv: spend.cv(),
                        anchor: spend.anchor(),
                        nullifier: spend.nullifier(),
                        rk: spend.rk(),
                        zkproof: spend.zkproof(),
                        spend_auth_sig: spend.spend_auth_sig(),
                    }
                }
                SaplingLayout::V5(bundle) => {
                    let spend = &bundle.spends()[index];
                    SaplingSpend {
                        cv: spend.cv(),
                        anchor: shared_anchor(),
                        nullifier: spend.nullifier(),
                        rk: spend.rk(),
                        zkproof: &bundle.spend_proofs()[index],
                        spend_auth_sig: &bundle.spend_auth_sigs()[index],
                    }
                }
                SaplingLayout::V7(effects, auth) => {
                    let spend = &effects.spends()[index];
                    SaplingSpend {
                        cv: spend.cv(),
                        anchor: shared_anchor(),
                        nullifier: spend.nullifier(),
                        rk: spend.rk(),
                        zkproof: &auth.spend_proofs()[index],
                        spend_auth_sig: auth.spend_auth_sigs()[index].signature(),
                    }
                }
            }
        })
    }

    /// Output descriptions, in transaction order
    pub fn outputs(&self) -> impl ExactSizeIterator<Item = SaplingOutput<'a>> + 'a {
        let layout = self.layout;

        (0..self.output_count()).map(move |index| match layout {
            SaplingLayout::V4(bundle) => {
                let output = &bundle.outputs()[index];
                SaplingOutput {
                    cv: output.cv(),
                    cmu: output.cmu(),
                    ephemeral_key: output.ephemeral_key(),
                    enc_ciphertext: output.enc_ciphertext(),
                    out_ciphertext: output.out_ciphertext(),
                    zkproof: output.zkproof(),
                }
            }
            SaplingLayout::V5(bundle) => {
                let output = &bundle.outputs()[index];
                SaplingOutput {
                    cv: output.cv(),
                    cmu: output.cmu(),
                    ephemeral_key: output.ephemeral_key(),
                    enc_ciphertext: output.enc_ciphertext(),
                    out_ciphertext: output.out_ciphertext(),
                    zkproof: &bundle.output_proofs()[index],
                }
            }
            SaplingLayout::V7(effects, auth) => {
                let output = &effects.outputs()[index];
                SaplingOutput {
                    cv: output.cv(),
                    cmu: output.cmu(),
                    ephemeral_key: output.ephemeral_key(),
                    enc_ciphertext: output.enc_ciphertext(),
                    out_ciphertext: output.out_ciphertext(),
                    zkproof: &auth.output_proofs()[index],
                }
            }
        })
    }

    /// Net value leaving the Sapling pool (a v7 transaction's Sapling value pool delta)
    pub fn value_balance(&self) -> Amount<NegativeAllowed> {
        self.value_balance
    }

    /// Binding signature
    pub fn binding_sig(&self) -> &'a [u8; 64] {
        self.binding_sig
    }
}

#[derive(Clone, Copy, Debug)]
enum OrchardSigs<'a> {
    Bare(&'a [[u8; 64]]),
    V7(&'a [OrchardSignatureBytes]),
}

/// Orchard-protocol bundle of a transaction: its Orchard or its Ironwood pool
#[derive(Clone, Copy, Debug)]
pub struct OrchardBundle<'a> {
    actions: &'a [OrchardActionBytes],
    version: orchard::bundle::BundleVersion,
    flags: orchard::bundle::Flags,
    value_balance: Amount<NegativeAllowed>,
    anchor: &'a [u8; 32],
    proof: &'a [u8],
    spend_auth_sigs: OrchardSigs<'a>,
    binding_sig: &'a [u8; 64],
}

impl<'a> OrchardBundle<'a> {
    /// `pool`'s bundle in `body`, flag bits read as `branch_id` defines them for that pool
    pub(super) fn new(
        body: &'a TransactionBodyBytes,
        branch_id: Option<BranchId>,
        pool: orchard::ValuePool,
    ) -> Result<Option<Self>, Malformed> {
        let bundle = match (body, pool) {
            (TransactionBodyBytes::Legacy(_), _) => None,
            (TransactionBodyBytes::V5(body), orchard::ValuePool::Orchard) => body.orchard(),
            (TransactionBodyBytes::V5(_), orchard::ValuePool::Ironwood) => None,
            (TransactionBodyBytes::V6(body), orchard::ValuePool::Orchard) => body.orchard(),
            (TransactionBodyBytes::V6(body), orchard::ValuePool::Ironwood) => body.ironwood(),
            (TransactionBodyBytes::V7(body), _) => return Self::v7(body, branch_id, pool),
        };
        let Some(bundle) = bundle else {
            return Ok(None);
        };
        if bundle.spend_auth_sigs().len() != bundle.actions().len() {
            return Err("Orchard-protocol bundle does not have one signature per action");
        }

        let (version, flags) = version_and_flags(bundle.flags(), branch_id, pool)?;

        Ok(Some(Self {
            actions: bundle.actions(),
            version,
            flags,
            value_balance: value_balance(bundle.value_balance())?,
            anchor: bundle.anchor(),
            proof: bundle.proof(),
            spend_auth_sigs: OrchardSigs::Bare(bundle.spend_auth_sigs()),
            binding_sig: bundle.binding_sig(),
        }))
    }

    fn v7(
        body: &'a V7TransactionBodyBytes,
        branch_id: Option<BranchId>,
        pool: orchard::ValuePool,
    ) -> Result<Option<Self>, Malformed> {
        let (effects, auth, bundle_type): (
            Option<&V7OrchardBundleBytes>,
            Option<&V7OrchardAuthBytes>,
            _,
        ) = match pool {
            orchard::ValuePool::Orchard => {
                (body.orchard(), body.orchard_auth(), BundleType::ORCHARD)
            }
            orchard::ValuePool::Ironwood => {
                (body.ironwood(), body.ironwood_auth(), BundleType::IRONWOOD)
            }
        };
        let Some(effects) = effects else {
            return Ok(None);
        };
        const NO_AUTH: Malformed = "v7 Orchard-protocol bundle has no authorizing data";
        let auth = auth.ok_or(NO_AUTH)?;
        if auth.spend_auth_sigs().len() != effects.actions().len() {
            return Err("Orchard-protocol bundle does not have one signature per action");
        }

        let (version, flags) = version_and_flags(effects.flags(), branch_id, pool)?;

        Ok(Some(Self {
            actions: effects.actions(),
            version,
            flags,
            value_balance: value_balance(body.zec_value_pool_delta(bundle_type).unwrap_or(0))?,
            anchor: auth.anchor().ok_or(NO_AUTH)?,
            proof: auth.proof(),
            spend_auth_sigs: OrchardSigs::V7(auth.spend_auth_sigs()),
            binding_sig: auth.binding_sig().ok_or(NO_AUTH)?.signature(),
        }))
    }

    /// Field elements `zcash_primitives` rejects at parse: nullifiers, `cmx` and the anchor
    /// must be canonical
    pub(super) fn check(&self) -> Result<(), Malformed> {
        use group::ff::PrimeField;

        let canonical =
            |bytes: &[u8; 32]| bool::from(halo2::pasta::pallas::Base::from_repr(*bytes).is_some());

        if canonical(self.anchor)
            && self
                .actions
                .iter()
                .all(|action| canonical(action.nullifier()) && canonical(action.cmx()))
        {
            Ok(())
        } else {
            Err("Orchard-protocol nullifier, note commitment or anchor is not canonical")
        }
    }

    /// Action descriptions, in transaction order
    pub fn actions(&self) -> &'a [OrchardActionBytes] {
        self.actions
    }

    /// Spend authorization signatures, one per action
    pub fn spend_auth_sigs(&self) -> impl ExactSizeIterator<Item = &'a [u8; 64]> + 'a {
        let sigs = self.spend_auth_sigs;

        (0..self.actions.len()).map(move |index| match sigs {
            OrchardSigs::Bare(sigs) => &sigs[index],
            OrchardSigs::V7(sigs) => sigs[index].signature(),
        })
    }

    /// Bundle version the transaction's consensus branch ID selects for this pool
    pub fn bundle_version(&self) -> orchard::bundle::BundleVersion {
        self.version
    }

    /// Flags, as the transaction's consensus branch ID defines them for this pool
    pub fn flags(&self) -> orchard::bundle::Flags {
        self.flags
    }

    /// Net value leaving the pool (a v7 transaction's value pool delta for it)
    pub fn value_balance(&self) -> Amount<NegativeAllowed> {
        self.value_balance
    }

    /// Anchor, as encoded
    pub fn anchor(&self) -> &'a [u8; 32] {
        self.anchor
    }

    /// Halo 2 proof, as encoded
    pub fn proof(&self) -> &'a [u8] {
        self.proof
    }

    /// Binding signature
    pub fn binding_sig(&self) -> &'a [u8; 64] {
        self.binding_sig
    }
}

fn version_and_flags(
    byte: u8,
    branch_id: Option<BranchId>,
    pool: orchard::ValuePool,
) -> Result<(orchard::bundle::BundleVersion, orchard::bundle::Flags), Malformed> {
    let version = branch_id
        .and_then(|branch_id| bundle_version_for_branch(branch_id, pool))
        .ok_or("Orchard-protocol bundle is not allowed under the consensus branch ID")?;
    let flags = orchard::bundle::Flags::from_byte(byte, version)
        .ok_or("Orchard-protocol bundle has reserved flag bits set")?;

    Ok((version, flags))
}

/// Rejects v7 signatures `zcash_primitives` can read but has no sighash for
pub(super) fn check_v7_sighash_info(body: &V7TransactionBodyBytes) -> Result<(), Malformed> {
    let v0 = |info: &SighashInfo| matches!(info, SighashInfo::V0);

    let transparent = body.transparent_auth().is_none_or(|auth| {
        auth.inputs()
            .iter()
            .chain(auth.pq_inputs())
            .all(|input| v0(input.sighash_info()))
    });
    let sapling = body.sapling_auth().is_none_or(|auth| {
        auth.binding_sig()
            .into_iter()
            .chain(auth.spend_auth_sigs())
            .all(|sig| v0(sig.sighash_info()))
    });
    let orchard = [body.orchard_auth(), body.ironwood_auth()]
        .into_iter()
        .flatten()
        .all(|auth| {
            auth.binding_sig()
                .into_iter()
                .chain(auth.spend_auth_sigs())
                .all(|sig| v0(sig.sighash_info()))
        });

    if transparent && sapling && orchard {
        Ok(())
    } else {
        Err("v7 transaction has an unsupported bundle or sighash version")
    }
}
