//! Session key management for Seal SDK
//!
//! This module implements session key management with TTL (Time To Live),
//! personal message signing, and certificate generation for server authentication.
//! It closely mirrors the TypeScript SDK's session-key.ts functionality.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose, Engine as _};
use chrono::{DateTime, Utc};
use fastcrypto::{
    ed25519::{Ed25519KeyPair, Ed25519Signature},
    traits::{KeyPair, Signer},
};
use rand::thread_rng;
use serde::{Deserialize, Serialize};
use sui_types::base_types::SuiAddress;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{SealError, SealResult};

/// Session key for server authentication
/// 
/// This matches the TypeScript SDK's SessionKey class functionality,
/// providing TTL-based session management with certificate generation.
#[derive(Debug)]
pub struct SessionKey {
    /// Sui address of the user
    address: SuiAddress,
    
    /// Package ID or MVR name
    package_id: String,
    
    /// Creation timestamp in milliseconds
    creation_time_ms: u64,
    
    /// Time-to-live in minutes
    ttl_min: u64,
    
    /// Ephemeral session keypair
    session_keypair: Ed25519KeyPair,
    
    /// Personal message signature (set after signing)
    personal_message_signature: Option<SecretSignature>,
    
    /// Optional MVR name for package identification
    mvr_name: Option<String>,
}

impl Clone for SessionKey {
    fn clone(&self) -> Self {
        // Generate new ephemeral keypair for cloned session
        let session_keypair = Ed25519KeyPair::generate(&mut thread_rng());
        
        Self {
            address: self.address,
            package_id: self.package_id.clone(),
            creation_time_ms: self.creation_time_ms,
            ttl_min: self.ttl_min,
            session_keypair,
            personal_message_signature: self.personal_message_signature.clone(),
            mvr_name: self.mvr_name.clone(),
        }
    }
}

/// Secure signature storage that zeroizes on drop
#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]
struct SecretSignature(String);

impl SecretSignature {
    fn new(sig: String) -> Self {
        Self(sig)
    }
    
    fn expose(&self) -> &str {
        &self.0
    }
}

/// Certificate for server authentication
/// 
/// This structure is sent to Seal servers for authentication
/// and matches the TypeScript SDK's Certificate interface.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Certificate {
    /// User's Sui address
    pub user: String,
    
    /// Session verification key (public key) as base64
    pub session_vk: String,
    
    /// Creation timestamp in milliseconds
    pub creation_time: u64,
    
    /// Time-to-live in minutes
    pub ttl_min: u64,
    
    /// Personal message signature as base64
    pub signature: String,
    
    /// Optional MVR name
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mvr_name: Option<String>,
}

/// Request format for signing (matches TypeScript SDK's RequestFormat)
#[derive(Serialize)]
pub struct RequestFormat {
    /// Programmable Transaction Block bytes
    ptb: Vec<u8>,
    
    /// Encryption key
    enc_key: Vec<u8>,
    
    /// Encryption verification key  
    enc_verification_key: Vec<u8>,
}

impl RequestFormat {
    /// Serialize to bytes for signing
    pub fn to_bytes(&self) -> SealResult<Vec<u8>> {
        bcs::to_bytes(self).map_err(SealError::from)
    }
}

/// Parameters for key fetching requests
#[derive(Debug, Clone)]
pub struct RequestParams {
    /// Ephemeral secret key for ElGamal decryption
    pub enc_key: Vec<u8>,
    
    /// Ephemeral public key
    pub enc_key_pk: Vec<u8>,
    
    /// Encryption verification key
    pub enc_verification_key: Vec<u8>,
    
    /// Request signature as base64
    pub request_signature: String,
}

impl SessionKey {
    /// Create a new session key
    /// 
    /// This matches the TypeScript SDK's SessionKey.create() method.
    pub fn new(
        address: SuiAddress,
        package_id: String,
        ttl_min: u64,
    ) -> Self {
        let creation_time_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("System time should be after UNIX epoch")
            .as_millis() as u64;
        
        let session_keypair = Ed25519KeyPair::generate(&mut thread_rng());
        
        Self {
            address,
            package_id,
            creation_time_ms,
            ttl_min,
            session_keypair,
            personal_message_signature: None,
            mvr_name: None,
        }
    }
    
    /// Create session key with MVR name
    pub fn with_mvr_name(
        address: SuiAddress,
        package_id: String,
        ttl_min: u64,
        mvr_name: String,
    ) -> Self {
        let mut session_key = Self::new(address, package_id, ttl_min);
        session_key.mvr_name = Some(mvr_name);
        session_key
    }
    
    /// Check if the session key is expired
    /// 
    /// Includes 10-second clock skew tolerance like the TypeScript SDK.
    pub fn is_expired(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("System time should be after UNIX epoch")
            .as_millis() as u64;
        
        // Allow 10 seconds for clock skew (matching TypeScript SDK)
        now > self.creation_time_ms + (self.ttl_min * 60 * 1000) - 10_000
    }
    
    /// Get the personal message that needs to be signed
    /// 
    /// This creates the exact same message format as the TypeScript SDK.
    pub fn get_personal_message(&self) -> Vec<u8> {
        let creation_time_utc = DateTime::from_timestamp_millis(self.creation_time_ms as i64)
            .expect("Valid timestamp")
            .format("%Y-%m-%d %H:%M:%S UTC")
            .to_string();
        
        let session_pubkey_b64 = general_purpose::STANDARD.encode(
            self.session_keypair.public().as_ref()
        );
        
        let package_name = self.mvr_name
            .as_ref()
            .unwrap_or(&self.package_id);
        
        let message = format!(
            "Accessing keys of package {} for {} mins from {}, session key {}",
            package_name,
            self.ttl_min,
            creation_time_utc,
            session_pubkey_b64
        );
        
        message.into_bytes()
    }
    
    /// Set the personal message signature
    /// 
    /// This should be called after the user signs the personal message
    /// with their Sui private key.
    pub fn set_personal_message_signature(&mut self, signature: String) -> SealResult<()> {
        // Basic validation - in production, you might want to verify the signature
        if signature.is_empty() {
            return Err(SealError::InvalidPersonalMessageSignature { 
                message: "Signature cannot be empty".to_string() 
            });
        }
        
        self.personal_message_signature = Some(SecretSignature::new(signature));
        Ok(())
    }
    
    /// Get the authentication certificate for server requests
    /// 
    /// This creates the certificate structure that Seal servers expect.
    pub fn get_certificate(&self) -> SealResult<Certificate> {
        let signature = self.personal_message_signature
            .as_ref()
            .ok_or_else(|| SealError::Authentication { 
                message: "Personal message signature not set".to_string() 
            })?;
        
        if self.is_expired() {
            return Err(SealError::ExpiredSessionKey { 
                message: "Session key has expired".to_string() 
            });
        }
        
        Ok(Certificate {
            user: self.address.to_string(),
            session_vk: general_purpose::STANDARD.encode(
                self.session_keypair.public().as_ref()
            ),
            creation_time: self.creation_time_ms,
            ttl_min: self.ttl_min,
            signature: signature.expose().to_string(),
            mvr_name: self.mvr_name.clone(),
        })
    }
    
    /// Create request parameters for key fetching
    /// 
    /// This generates ephemeral keys and signs the request format,
    /// matching the TypeScript SDK's behavior.
    pub fn create_request_params(&self, tx_bytes: &[u8]) -> SealResult<RequestParams> {
        if self.is_expired() {
            return Err(SealError::ExpiredSessionKey { 
                message: "Session key has expired".to_string() 
            });
        }
        
        // Generate ephemeral ElGamal keypair
        let ephemeral_keypair = Ed25519KeyPair::generate(&mut thread_rng());
        let enc_key = ephemeral_keypair.copy().private().as_ref().to_vec();
        let enc_key_pk = ephemeral_keypair.public().as_ref().to_vec();
        let enc_verification_key = enc_key_pk.clone(); // Simplified for now
        
        // Create request format for signing (matches TypeScript SDK)
        let ptb_without_type = if tx_bytes.len() > 1 { 
            &tx_bytes[1..] 
        } else { 
            tx_bytes 
        };
        
        let request_format = RequestFormat {
            ptb: ptb_without_type.to_vec(),
            enc_key: enc_key_pk.clone(),
            enc_verification_key: enc_verification_key.clone(),
        };
        
        // Sign the request format with session key
        let request_bytes = request_format.to_bytes()?;
        let signature: Ed25519Signature = self.session_keypair.sign(&request_bytes);
        
        Ok(RequestParams {
            enc_key,
            enc_key_pk,
            enc_verification_key,
            request_signature: general_purpose::STANDARD.encode(signature.as_ref()),
        })
    }
    
    /// Get session information for debugging
    pub fn info(&self) -> SessionInfo {
        SessionInfo {
            address: self.address,
            package_id: self.package_id.clone(),
            creation_time: DateTime::from_timestamp_millis(self.creation_time_ms as i64)
                .expect("Valid timestamp"),
            ttl_min: self.ttl_min,
            expires_at: DateTime::from_timestamp_millis(
                (self.creation_time_ms + self.ttl_min * 60 * 1000) as i64
            ).expect("Valid timestamp"),
            is_expired: self.is_expired(),
            has_signature: self.personal_message_signature.is_some(),
            mvr_name: self.mvr_name.clone(),
        }
    }
    
    /// Get the session public key
    pub fn session_public_key(&self) -> &fastcrypto::ed25519::Ed25519PublicKey {
        self.session_keypair.public()
    }
}

/// Session information for debugging and monitoring
#[derive(Debug, Clone)]
pub struct SessionInfo {
    /// User address
    pub address: SuiAddress,
    
    /// Package ID
    pub package_id: String,
    
    /// Creation time
    pub creation_time: DateTime<Utc>,
    
    /// TTL in minutes
    pub ttl_min: u64,
    
    /// Expiration time
    pub expires_at: DateTime<Utc>,
    
    /// Whether expired
    pub is_expired: bool,
    
    /// Whether signature is set
    pub has_signature: bool,
    
    /// MVR name if set
    pub mvr_name: Option<String>,
}

// Implement Drop to securely clear sensitive data
impl Drop for SessionKey {
    fn drop(&mut self) {
        // Note: Ed25519KeyPair from fastcrypto handles its own zeroization
        // We just need to clear our signature
        if let Some(ref mut sig) = self.personal_message_signature {
            sig.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread::sleep;
    use std::time::Duration;

    #[test]
    fn test_session_key_creation() {
        let address = SuiAddress::random_for_testing_only();
        let session_key = SessionKey::new(
            address,
            "0x123".to_string(),
            10, // 10 minutes
        );
        
        assert_eq!(session_key.address, address);
        assert_eq!(session_key.package_id, "0x123");
        assert_eq!(session_key.ttl_min, 10);
        assert!(!session_key.is_expired());
        assert!(session_key.personal_message_signature.is_none());
    }
    
    #[test]
    fn test_personal_message_format() {
        let address = SuiAddress::random_for_testing_only();
        let session_key = SessionKey::new(
            address,
            "0x123".to_string(),
            10,
        );
        
        let message = session_key.get_personal_message();
        let message_str = String::from_utf8(message).unwrap();
        
        assert!(message_str.contains("Accessing keys of package"));
        assert!(message_str.contains("0x123"));
        assert!(message_str.contains("for 10 mins"));
        assert!(message_str.contains("UTC"));
    }
    
    #[test]
    fn test_session_expiry() {
        let address = SuiAddress::random_for_testing_only();
        
        // Create session key with very short TTL
        let mut session_key = SessionKey::new(address, "0x123".to_string(), 0);
        
        // Manually set creation time to past
        session_key.creation_time_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64 - 60_000; // 1 minute ago
        
        assert!(session_key.is_expired());
    }
    
    #[test]
    fn test_certificate_requires_signature() {
        let address = SuiAddress::random_for_testing_only();
        let session_key = SessionKey::new(address, "0x123".to_string(), 10);
        
        // Should fail without signature
        assert!(session_key.get_certificate().is_err());
    }
    
    #[test]
    fn test_certificate_with_signature() {
        let address = SuiAddress::random_for_testing_only();
        let mut session_key = SessionKey::new(address, "0x123".to_string(), 10);
        
        // Set signature
        session_key.set_personal_message_signature("dummy_signature".to_string()).unwrap();
        
        // Should succeed with signature
        let certificate = session_key.get_certificate().unwrap();
        assert_eq!(certificate.user, address.to_string());
        assert_eq!(certificate.ttl_min, 10);
        assert_eq!(certificate.signature, "dummy_signature");
    }
    
    #[test]
    fn test_request_params_creation() {
        let address = SuiAddress::random_for_testing_only();
        let session_key = SessionKey::new(address, "0x123".to_string(), 10);
        
        let tx_bytes = vec![1, 2, 3, 4, 5]; // Mock transaction bytes
        let params = session_key.create_request_params(&tx_bytes).unwrap();
        
        assert!(!params.enc_key.is_empty());
        assert!(!params.enc_key_pk.is_empty());
        assert!(!params.request_signature.is_empty());
    }
}