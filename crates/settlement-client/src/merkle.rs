use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vuap_protocol::Digest256;

use crate::error::SettlementClientError;

pub const TAG_MERKLE_LEAF: &[u8] = b"VUAP:MERKLE:LEAF:v1";
pub const TAG_MERKLE_NODE: &[u8] = b"VUAP:MERKLE:NODE:v1";

/// Inclusion proof for a single receipt hash inside a `ReceiptMerkleTree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    pub leaf_index: usize,
    pub leaf_hash: Digest256,
    /// `(sibling_hash, sibling_is_left)` pairs from leaf level up to root.
    pub siblings: Vec<(Digest256, bool)>,
}

/// Deterministic SHA-256 binary Merkle tree over a sequence of receipt hashes.
///
/// Odd layers duplicate their trailing node so every level has even arity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptMerkleTree {
    leaves: Vec<Digest256>,
    layers: Vec<Vec<Digest256>>,
}

impl ReceiptMerkleTree {
    pub fn from_receipt_hashes(receipt_hashes: &[Digest256]) -> Result<Self, SettlementClientError> {
        if receipt_hashes.is_empty() {
            return Err(SettlementClientError::EmptyReceiptList);
        }

        let leaves: Vec<Digest256> = receipt_hashes.iter().map(hash_leaf).collect();
        let mut layers = vec![leaves.clone()];

        while layers.last().unwrap().len() > 1 {
            let current = layers.last().unwrap();
            let mut next = Vec::with_capacity(current.len().div_ceil(2));
            for chunk in current.chunks(2) {
                let left = chunk[0];
                let right = if chunk.len() == 2 { chunk[1] } else { chunk[0] };
                next.push(hash_node(&left, &right));
            }
            layers.push(next);
        }

        Ok(Self { leaves, layers })
    }

    pub fn root(&self) -> Digest256 {
        self.layers.last().unwrap()[0]
    }

    pub fn leaf_count(&self) -> usize {
        self.leaves.len()
    }

    pub fn prove(&self, leaf_index: usize) -> Result<MerkleProof, SettlementClientError> {
        if leaf_index >= self.leaves.len() {
            return Err(SettlementClientError::LeafIndexOutOfBounds {
                index: leaf_index,
                leaf_count: self.leaves.len(),
            });
        }

        let mut idx = leaf_index;
        let mut siblings = Vec::with_capacity(self.layers.len().saturating_sub(1));

        for layer in &self.layers[..self.layers.len() - 1] {
            let (sibling_idx, is_left) = if idx % 2 == 0 {
                let right = if idx + 1 < layer.len() { idx + 1 } else { idx };
                (right, false)
            } else {
                (idx - 1, true)
            };
            siblings.push((layer[sibling_idx], is_left));
            idx /= 2;
        }

        Ok(MerkleProof {
            leaf_index,
            leaf_hash: self.leaves[leaf_index],
            siblings,
        })
    }

    pub fn verify_proof(receipt_hash: &Digest256, proof: &MerkleProof, expected_root: &Digest256) -> bool {
        let mut computed = hash_leaf(receipt_hash);
        if computed != proof.leaf_hash {
            return false;
        }
        for (sibling, sibling_is_left) in &proof.siblings {
            computed = if *sibling_is_left {
                hash_node(sibling, &computed)
            } else {
                hash_node(&computed, sibling)
            };
        }
        &computed == expected_root
    }
}

fn hash_leaf(receipt_hash: &Digest256) -> Digest256 {
    let mut hasher = Sha256::new();
    hasher.update(TAG_MERKLE_LEAF);
    hasher.update(receipt_hash.0);
    Digest256(hasher.finalize().into())
}

fn hash_node(left: &Digest256, right: &Digest256) -> Digest256 {
    let mut hasher = Sha256::new();
    hasher.update(TAG_MERKLE_NODE);
    hasher.update(left.0);
    hasher.update(right.0);
    Digest256(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_tree_builds_proves_and_rejects_tampering() {
        let hashes = vec![
            Digest256([0x01; 32]),
            Digest256([0x02; 32]),
            Digest256([0x03; 32]),
            Digest256([0x04; 32]),
            Digest256([0x05; 32]),
        ];
        let tree = ReceiptMerkleTree::from_receipt_hashes(&hashes).unwrap();
        let root = tree.root();

        for (i, h) in hashes.iter().enumerate() {
            let proof = tree.prove(i).unwrap();
            assert!(ReceiptMerkleTree::verify_proof(h, &proof, &root));
        }

        let proof_0 = tree.prove(0).unwrap();
        assert!(!ReceiptMerkleTree::verify_proof(&Digest256([0xFF; 32]), &proof_0, &root));
    }
}