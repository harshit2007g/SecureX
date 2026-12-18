use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::commitment::EthAddress;

/// Target chain and contract configuration for `VuapSettlement` JSON-RPC calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementRpcConfig {
    pub rpc_url: String,
    pub chain_id: u64,
    pub contract_address: EthAddress,
}

/// Unsigned transaction call envelope prepared for signing or `eth_call`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionRequest {
    pub from: EthAddress,
    pub to: EthAddress,
    pub chain_id: u64,
    pub nonce: u64,
    pub value_wei: u128,
    pub gas_limit: u64,
    pub data: Vec<u8>,
}

/// Parsed JSON-RPC response for a submitted transaction hash or call result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcResponse {
    Result(String),
    Error { code: i64, message: String },
}

/// Builds standard Ethereum JSON-RPC 2.0 request payloads without tying callers to a specific HTTP client.
#[derive(Debug, Clone)]
pub struct SettlementRpcClient {
    config: SettlementRpcConfig,
}

impl SettlementRpcClient {
    pub fn new(config: SettlementRpcConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &SettlementRpcConfig {
        &self.config
    }

    /// Formats a `0x`-prefixed Ethereum address string.
    pub fn format_address(addr: &EthAddress) -> String {
        format!("0x{}", hex::encode(addr.0))
    }

    /// Builds an `eth_call` JSON-RPC 2.0 request body for read-only calls (e.g., `verifyReceiptInclusion`).
    pub fn build_eth_call(&self, id: u64, calldata: &[u8]) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "eth_call",
            "params": [
                {
                    "to": Self::format_address(&self.config.contract_address),
                    "data": format!("0x{}", hex::encode(calldata))
                },
                "latest"
            ]
        })
    }

    /// Builds an `eth_sendRawTransaction` JSON-RPC 2.0 request body for a signed transaction.
    pub fn build_send_raw_tx(&self, id: u64, signed_tx_bytes: &[u8]) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "eth_sendRawTransaction",
            "params": [format!("0x{}", hex::encode(signed_tx_bytes))]
        })
    }

    /// Builds an `eth_getTransactionReceipt` JSON-RPC 2.0 request body for confirmation polling.
    pub fn build_get_receipt(&self, id: u64, tx_hash_hex: &str) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "eth_getTransactionReceipt",
            "params": [tx_hash_hex]
        })
    }

    /// Builds an `eth_getTransactionCount` JSON-RPC 2.0 request body to fetch the sender's next nonce.
    pub fn build_get_nonce(&self, id: u64, sender: &EthAddress) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "eth_getTransactionCount",
            "params": [Self::format_address(sender), "pending"]
        })
    }

    /// Constructs an unsigned `TransactionRequest` bound to the configured contract and chain ID.
    pub fn prepare_tx(
        &self,
        from: EthAddress,
        nonce: u64,
        value_wei: u128,
        gas_limit: u64,
        calldata: Vec<u8>,
    ) -> TransactionRequest {
        TransactionRequest {
            from,
            to: self.config.contract_address,
            chain_id: self.config.chain_id,
            nonce,
            value_wei,
            gas_limit,
            data: calldata,
        }
    }

    /// Parses a JSON-RPC 2.0 response payload into either a string result or a structured error.
    pub fn parse_string_response(body: &str) -> Result<RpcResponse, serde_json::Error> {
        let v: Value = serde_json::from_str(body)?;
        if let Some(err) = v.get("error") {
            let code = err.get("code").and_then(Value::as_i64).unwrap_or(-1);
            let message = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown rpc error")
                .to_string();
            return Ok(RpcResponse::Error { code, message });
        }
        let result = v
            .get("result")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        Ok(RpcResponse::Result(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_client() -> SettlementRpcClient {
        SettlementRpcClient::new(SettlementRpcConfig {
            rpc_url: "http://127.0.0.1:8545".to_string(),
            chain_id: 31337,
            contract_address: EthAddress([0x5F; 20]),
        })
    }

    #[test]
    fn builds_valid_eth_call_and_raw_tx_json_rpc_payloads() {
        let client = sample_client();

        let call = client.build_eth_call(1, &[0x4c, 0x13, 0xa8, 0xe1]);
        assert_eq!(call["jsonrpc"], "2.0");
        assert_eq!(call["method"], "eth_call");
        assert_eq!(call["params"][0]["data"], "0x4c13a8e1");
        assert_eq!(call["params"][1], "latest");

        let raw_tx = client.build_send_raw_tx(2, &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(raw_tx["method"], "eth_sendRawTransaction");
        assert_eq!(raw_tx["params"][0], "0xdeadbeef");

        let nonce = client.build_get_nonce(3, &EthAddress([0xAA; 20]));
        assert_eq!(nonce["method"], "eth_getTransactionCount");
        assert_eq!(nonce["params"][1], "pending");
    }

    #[test]
    fn parses_rpc_result_and_error_responses() {
        let ok_json = r#"{"jsonrpc":"2.0","id":1,"result":"0xabc123"}"#;
        assert_eq!(
            SettlementRpcClient::parse_string_response(ok_json).unwrap(),
            RpcResponse::Result("0xabc123".to_string())
        );

        let err_json =
            r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"nonce too low"}}"#;
        assert_eq!(
            SettlementRpcClient::parse_string_response(err_json).unwrap(),
            RpcResponse::Error {
                code: -32000,
                message: "nonce too low".to_string()
            }
        );
    }
}