use serde::{Deserialize, Serialize};
use vuap_protocol::{
    CanonicalEncode, Digest256, KeyPair, PublicKeyBytes, SessionId, SignatureBytes,
};

pub const TAG_TDX_REPORT_DATA: &[u8] = b"VUAP:TDX:REPORT_DATA:v1";
pub const SIG_TDX_QUOTE: &[u8] = b"VUAP:TDX:QUOTE_SIG:v1";
pub const SIG_MOCK_QUOTE: &[u8] = b"VUAP:DEV_MOCK:QUOTE_SIG:DO_NOT_TRUST_IN_PROD";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TeePlatform {
    IntelTdx,
    DevelopmentMock,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuoteReportData {
    pub session_id: SessionId,
    pub meter_public_key: PublicKeyBytes,
    pub session_challenge: Digest256,
    pub runtime_config_hash: Digest256,
}

impl CanonicalEncode for QuoteReportData {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        self.session_id.encode_canonical(buf);
        self.meter_public_key.encode_canonical(buf);
        self.session_challenge.encode_canonical(buf);
        self.runtime_config_hash.encode_canonical(buf);
    }
}

impl QuoteReportData {
    pub fn commitment_digest(&self) -> Digest256 {
        Digest256::sha256_tagged(TAG_TDX_REPORT_DATA, &self.to_canonical_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAttestationQuote {
    pub platform: TeePlatform,
    pub measurement: Digest256,
    pub runtime_measurement: Digest256,
    pub report_data: QuoteReportData,
    pub report_data_digest: Digest256,
    pub issued_at: u64,
    pub platform_signer_pubkey: PublicKeyBytes,
    pub platform_signature: SignatureBytes,
}

impl RemoteAttestationQuote {
    pub fn canonical_quote_body(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        let platform_tag: u8 = match self.platform {
            TeePlatform::IntelTdx => 1,
            TeePlatform::DevelopmentMock => 255,
        };
        platform_tag.encode_canonical(&mut buf);
        self.measurement.encode_canonical(&mut buf);
        self.runtime_measurement.encode_canonical(&mut buf);
        self.report_data.encode_canonical(&mut buf);
        self.report_data_digest.encode_canonical(&mut buf);
        self.issued_at.encode_canonical(&mut buf);
        self.platform_signer_pubkey.encode_canonical(&mut buf);
        buf
    }

    pub fn quote_digest(&self) -> Digest256 {
        Digest256::sha256_tagged(b"VUAP:ATTESTATION_QUOTE:v1", &self.canonical_quote_body())
    }
}

pub trait TeePlatformBackend {
    fn platform(&self) -> TeePlatform;
    fn code_measurement(&self) -> Digest256;
    fn runtime_measurement(&self) -> Digest256;
    fn generate_quote(
        &self,
        report_data: QuoteReportData,
        issued_at: u64,
    ) -> Result<RemoteAttestationQuote, String>;
}

pub struct IntelTdxQuoteBackend {
    mr_td: Digest256,
    rtmr: Digest256,
    quoting_enclave_key: KeyPair,
}

impl IntelTdxQuoteBackend {
    pub fn new(mr_td: Digest256, rtmr: Digest256, quoting_enclave_key: KeyPair) -> Self {
        Self {
            mr_td,
            rtmr,
            quoting_enclave_key,
        }
    }

    pub fn platform_public_key(&self) -> PublicKeyBytes {
        self.quoting_enclave_key.public_key()
    }
}

impl TeePlatformBackend for IntelTdxQuoteBackend {
    fn platform(&self) -> TeePlatform {
        TeePlatform::IntelTdx
    }

    fn code_measurement(&self) -> Digest256 {
        self.mr_td
    }

    fn runtime_measurement(&self) -> Digest256 {
        self.rtmr
    }

    fn generate_quote(
        &self,
        report_data: QuoteReportData,
        issued_at: u64,
    ) -> Result<RemoteAttestationQuote, String> {
        let report_data_digest = report_data.commitment_digest();
        let mut quote = RemoteAttestationQuote {
            platform: TeePlatform::IntelTdx,
            measurement: self.mr_td,
            runtime_measurement: self.rtmr,
            report_data,
            report_data_digest,
            issued_at,
            platform_signer_pubkey: self.quoting_enclave_key.public_key(),
            platform_signature: SignatureBytes([0u8; 64]),
        };
        quote.platform_signature = self
            .quoting_enclave_key
            .sign_domain(SIG_TDX_QUOTE, &quote.canonical_quote_body());
        Ok(quote)
    }
}

pub struct DevelopmentMockTeeBackend {
    measurement: Digest256,
    runtime_measurement: Digest256,
    mock_signer_key: KeyPair,
}

impl DevelopmentMockTeeBackend {
    pub fn new(label: &str, mock_signer_key: KeyPair) -> Self {
        let measurement =
            Digest256::sha256_tagged(b"VUAP:DEV_MOCK_MRTD:v1", label.as_bytes());
        let runtime_measurement =
            Digest256::sha256_tagged(b"VUAP:DEV_MOCK_RTMR:v1", label.as_bytes());
        Self {
            measurement,
            runtime_measurement,
            mock_signer_key,
        }
    }

    pub fn platform_public_key(&self) -> PublicKeyBytes {
        self.mock_signer_key.public_key()
    }
}

impl TeePlatformBackend for DevelopmentMockTeeBackend {
    fn platform(&self) -> TeePlatform {
        TeePlatform::DevelopmentMock
    }

    fn code_measurement(&self) -> Digest256 {
        self.measurement
    }

    fn runtime_measurement(&self) -> Digest256 {
        self.runtime_measurement
    }

    fn generate_quote(
        &self,
        report_data: QuoteReportData,
        issued_at: u64,
    ) -> Result<RemoteAttestationQuote, String> {
        let report_data_digest = report_data.commitment_digest();
        let mut quote = RemoteAttestationQuote {
            platform: TeePlatform::DevelopmentMock,
            measurement: self.measurement,
            runtime_measurement: self.runtime_measurement,
            report_data,
            report_data_digest,
            issued_at,
            platform_signer_pubkey: self.mock_signer_key.public_key(),
            platform_signature: SignatureBytes([0u8; 64]),
        };
        quote.platform_signature = self
            .mock_signer_key
            .sign_domain(SIG_MOCK_QUOTE, &quote.canonical_quote_body());
        Ok(quote)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vuap_protocol::verify_domain;

    #[test]
    fn tdx_and_mock_quotes_are_deterministic_and_distinctly_signed() {
        let session_id = SessionId(Digest256([0x11; 32]));
        let meter_pub = PublicKeyBytes([0x22; 32]);
        let challenge = Digest256([0x33; 32]);
        let cfg = Digest256([0x44; 32]);

        let report_data = QuoteReportData {
            session_id,
            meter_public_key: meter_pub,
            session_challenge: challenge,
            runtime_config_hash: cfg,
        };

        let tdx_backend = IntelTdxQuoteBackend::new(
            Digest256([0xAA; 32]),
            Digest256([0xBB; 32]),
            KeyPair::from_seed([0x01; 32]),
        );
        let tdx_quote = tdx_backend
            .generate_quote(report_data.clone(), 1_800_000_000)
            .unwrap();
        assert_eq!(tdx_quote.platform, TeePlatform::IntelTdx);
        assert!(verify_domain(
            &tdx_backend.platform_public_key(),
            SIG_TDX_QUOTE,
            &tdx_quote.canonical_quote_body(),
            &tdx_quote.platform_signature,
            "tdx_quote"
        )
        .is_ok());

        let mock_backend =
            DevelopmentMockTeeBackend::new("dev-sim", KeyPair::from_seed([0x02; 32]));
        let mock_quote = mock_backend
            .generate_quote(report_data, 1_800_000_000)
            .unwrap();
        assert_eq!(mock_quote.platform, TeePlatform::DevelopmentMock);
        assert!(verify_domain(
            &mock_backend.platform_public_key(),
            SIG_MOCK_QUOTE,
            &mock_quote.canonical_quote_body(),
            &mock_quote.platform_signature,
            "mock_quote"
        )
        .is_ok());
    }
}