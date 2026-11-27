use serde::{Deserialize, Serialize};

use crate::evm::types::{EVMAddress, EVMU256};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ConstantPairMetadata {
    pub token: EVMAddress,
    pub faucet: EVMAddress,
    pub ratio: EVMU256,
}

impl ConstantPairMetadata {
    pub fn new(token: EVMAddress, faucet: EVMAddress, ratio: EVMU256) -> Self {
        Self { token, faucet, ratio }
    }

    pub fn from_return_data(by: &Vec<u8>) -> Vec<Self> {
        let mut ret = Vec::new();
        // The bytes come from an on-chain call. Malformed/unexpected data is
        // an empty metadata list, never a panic.
        let parsed = match ethers::abi::decode(
            &[ethers::abi::ParamType::Array(Box::new(ethers::abi::ParamType::Tuple(
                vec![
                    ethers::abi::ParamType::Address,
                    ethers::abi::ParamType::Address,
                    ethers::abi::ParamType::Uint(256),
                ],
            )))],
            by,
        ) {
            Ok(parsed) => parsed,
            Err(e) => {
                tracing::warn!("cannot decode ConstantPairMetadata return data: {e}");
                return ret;
            }
        };

        for parsed_token in parsed {
            let ethers::abi::Token::Tuple(tokens) = parsed_token else {
                tracing::warn!("unexpected ConstantPairMetadata token: {parsed_token:?}");
                continue;
            };
            let (token_t, faucet_t, ratio_t) = match (tokens.first(), tokens.get(1), tokens.get(2)) {
                (Some(a), Some(b), Some(c)) => (a.clone(), b.clone(), c.clone()),
                _ => {
                    tracing::warn!("ConstantPairMetadata tuple has fewer than 3 fields");
                    continue;
                }
            };

            if let (
                ethers::abi::Token::Address(token_u),
                ethers::abi::Token::Address(faucet_u),
                ethers::abi::Token::Uint(ratio_u),
            ) = (token_t, faucet_t, ratio_t)
            {
                let token = EVMAddress::from_slice(token_u.as_bytes());
                let faucet = EVMAddress::from_slice(faucet_u.as_bytes());
                let ratio = EVMU256::from_limbs(ratio_u.0);
                ret.push(Self::new(token, faucet, ratio));
            } else {
                tracing::warn!("ConstantPairMetadata tuple has unexpected field types");
            }
        }
        ret
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_return_data_yields_no_metadata_instead_of_panicking() {
        assert!(ConstantPairMetadata::from_return_data(&vec![0xff, 0x00]).is_empty());
        assert!(ConstantPairMetadata::from_return_data(&vec![]).is_empty());
    }
}
