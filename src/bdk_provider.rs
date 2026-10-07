// RGB API library for smart contracts on Bitcoin & Lightning network
//
// SPDX-License-Identifier: Apache-2.0
//
// Copyright (C) 2025 RGB-Tools developers. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::convert::Infallible;

use bdk_wallet::bitcoin::psbt::raw::ProprietaryKey as BdkPropKey;
use bdk_wallet::bitcoin::psbt::{Output as BdkOutput, Psbt as BdkPsbt};
use bdk_wallet::bitcoin::{Amount, ScriptBuf};
use bdk_wallet::{PersistedWallet, TxOrdering};
use psrgbt::{RgbPsbtExt, Terminal};
use rgbstd::containers::Transfer;
use rgbstd::invoice::{Beneficiary, RgbInvoice};
use rgbstd::rgbcore::dbc::tapret::TapretCommitment;
use rgbstd::rgbcore::seals::txout::CloseMethod;
use rgbstd::{Outpoint, Txid};

use super::*;
use crate::pay::PsbtMeta;
use crate::{CompositionError, WalletError};

impl<D> WalletProvider for PersistedWallet<D> {
    type P = BdkPropKey;
    type O = BdkOutput;
    type Psbt = BdkPsbt;

    fn close_method(&self) -> CloseMethod {
        // until BDK supports Tapret tweaks
        CloseMethod::OpretFirst
    }

    fn is_unspent(&self, outpoint: Outpoint) -> bool {
        self.list_unspent().any(|utxo| utxo.outpoint == outpoint)
    }

    fn has_outpoint(&self, outpoint: Outpoint) -> bool {
        self.list_output().any(|output| output.outpoint == outpoint)
    }

    fn should_include_witness(&self, witness_id: Option<Txid>) -> bool {
        if let Some(witness_id) = witness_id {
            self.transactions().any(|tx| tx.tx_node.txid == witness_id)
        } else {
            false
        }
    }

    fn add_tapret_tweak(
        &mut self,
        _terminal: Terminal,
        _tweak: TapretCommitment,
    ) -> Result<(), Infallible> {
        panic!("BDK does not support Tapret tweaks")
    }

    fn try_add_tapret_tweak(
        &mut self,
        _transfer: Transfer,
        _txid: &Txid,
    ) -> Result<(), Box<WalletError>> {
        Err(Box::new(WalletError::Custom("BDK does not support Tapret tweaks".to_string())))
    }

    fn create_psbt(
        &mut self,
        invoice: &RgbInvoice,
        close_method: CloseMethod,
        prev_outpoints: impl IntoIterator<Item = Outpoint>,
        params: TransferParams,
    ) -> Result<(Self::Psbt, PsbtMeta), CompositionError> {
        if matches!(close_method, CloseMethod::TapretFirst) {
            return Err(CompositionError::UnsupportedCloseMethod(
                "BDK does not support Tapret commitment method".to_string(),
            ));
        }

        let mut tx_builder = self.build_tx();
        // BDK doesn't know which UTXOs hold RGB state: letting it add inputs to the given
        // ones would burn the RGB state of the added ones
        tx_builder
            .ordering(TxOrdering::Untouched)
            .manually_selected_only()
            .add_data(&[0; 32]);

        for outpoint in prev_outpoints {
            tx_builder
                .add_utxo(outpoint)
                .map_err(|e| CompositionError::Unexpected(e.to_string()))?;
        }

        let (_, beneficiary_script) = match invoice.beneficiary.into_inner() {
            Beneficiary::BlindedSeal(_) => (None, None),
            Beneficiary::WitnessVout(pay2vout, _) => {
                let script = ScriptBuf::from_bytes(pay2vout.to_script().to_bytes());
                tx_builder.add_recipient(script.clone(), Amount::from_sat(params.min_amount));
                (Some(0u32), Some(script))
            }
        };

        tx_builder.fee_absolute(Amount::from_sat(params.tx.fee_sats));

        let mut psbt = tx_builder
            .finish()
            .map_err(|e| CompositionError::Unexpected(e.to_string()))?;

        let beneficiary_vout = if let Some(script) = beneficiary_script.clone() {
            psbt.unsigned_tx
                .output
                .iter()
                .position(|o| o.script_pubkey == script)
                .map(|i| i as u32)
        } else {
            None
        };

        let change_vout = psbt
            .unsigned_tx
            .output
            .iter()
            .enumerate()
            .find(|(idx, output)| {
                self.is_mine(output.script_pubkey.clone())
                    && (beneficiary_vout != Some(*idx as u32))
            })
            .map(|(idx, _)| idx as u32);

        psbt.set_opret_host();

        let meta = PsbtMeta {
            beneficiary_vout,
            change_vout,
        };

        Ok((psbt, meta))
    }
}

#[cfg(test)]
mod test {
    use bdk_wallet::bitcoin::Network;
    use bdk_wallet::test_utils::{get_test_wpkh_and_change_desc, receive_output, ReceiveTo};
    use bdk_wallet::{ChangeSet, Wallet, WalletPersister};
    use rgbstd::invoice::{RgbInvoiceBuilder, XChainNet};
    use rgbstd::SecretSeal;
    use strict_types::StrictDumb;

    use super::*;
    use crate::TransferParams;

    struct NoPersister;

    impl WalletPersister for NoPersister {
        type Error = Infallible;

        fn initialize(_: &mut Self) -> Result<ChangeSet, Infallible> { Ok(ChangeSet::default()) }

        fn persist(_: &mut Self, _: &ChangeSet) -> Result<(), Infallible> { Ok(()) }
    }

    #[test]
    fn create_psbt_spends_only_given_outpoints() {
        let (descriptor, change_descriptor) = get_test_wpkh_and_change_desc();
        let mut wallet = Wallet::create(descriptor, change_descriptor)
            .network(Network::Regtest)
            .create_wallet(&mut NoPersister)
            .unwrap();
        // the UTXO with the RGB state to spend can't pay the fee by itself, while another UTXO
        // of the wallet (which may hold other RGB assets) could
        let rgb_outpoint =
            receive_output(&mut wallet, Amount::from_sat(1000), ReceiveTo::Mempool(0));
        receive_output(&mut wallet, Amount::from_sat(100_000), ReceiveTo::Mempool(0));
        let invoice = RgbInvoiceBuilder::new(XChainNet::BitcoinRegtest(Beneficiary::BlindedSeal(
            SecretSeal::strict_dumb(),
        )))
        .finish();

        let res = wallet.create_psbt(
            &invoice,
            CloseMethod::OpretFirst,
            [rgb_outpoint],
            TransferParams::with(2000, 0),
        );

        match res {
            Ok((psbt, _)) => {
                let inputs = psbt
                    .unsigned_tx
                    .input
                    .iter()
                    .map(|input| input.previous_output)
                    .collect::<Vec<_>>();
                panic!("PSBT spends outpoints which were not given: {inputs:?}");
            }
            Err(err) => assert!(err.to_string().contains("Insufficient funds"), "{err}"),
        }
    }
}
