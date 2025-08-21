//! # Seal SDK for Rust
//!
//! Production-ready Rust SDK for [Seal](https://github.com/MystenLabs/seal) - 
//! Identity-Based Encryption with threshold cryptography.
//!
//! ## Features
//!
//! - 🔐 Identity-Based Encryption (IBE) with threshold cryptography
//! - 🌐 Production server integration (Mysten Labs testnet/mainnet)
//! - ⚡ High-performance async/await API
//! - 🛡️ Secure session management with TTL
//! - 🔗 Sui blockchain integration
//! - 📦 Compatible with TypeScript SDK API patterns
//!
//! ## Quick Start
//!
//! ```rust,no_run
//! use seal_sdk::{SealClient, SealClientConfig, EncryptOptions, DecryptOptions};
//!
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // Initialize client with default Mysten Labs servers
//! let client = SealClient::new(SealClientConfig::default()).await?;
//!
//! // Encrypt data
//! let data = b"Hello, Seal!";
//! let encrypted = client.encrypt(EncryptOptions {
//!     data: data.to_vec(),
//!     threshold: 2,
//!     package_id: "0x123...".to_string(),
//!     id: "my-file".to_string(),
//!     aad: None,
//! }).await?;
//!
//! // Decrypt with session key
//! let decrypted = client.decrypt(DecryptOptions {
//!     data: encrypted.encrypted_object,
//!     session_key,
//!     tx_bytes: vec![],
//!     check_share_consistency: None,
//! }).await?;
//!
//! assert_eq!(data, &decrypted[..]);
//! # Ok(())
//! # }
//! ```
//!
//! ## Architecture
//!
//! The SDK is built with a layered architecture:
//!
//! - **Client Layer**: High-level API matching TypeScript SDK patterns
//! - **Network Layer**: Server communication with ElGamal key exchange  
//! - **Session Layer**: TTL-based session management with certificates
//! - **Crypto Layer**: Reuses battle-tested Seal crypto crates
//!
//! ## Examples
//!
//! See the [examples directory](https://github.com/your-org/seal-sdk-rust/tree/main/examples)
//! for comprehensive usage examples including:
//!
//! - Basic encryption/decryption
//! - Server integration with custom configurations
//! - Walrus storage integration

#![cfg_attr(docsrs, feature(doc_cfg))]
#![deny(missing_docs)]
#![warn(clippy::all)]

// Public API exports
pub use client::SealClient;
pub use types::SealClientConfig;
pub use error::{SealError, SealResult};
pub use session_key::{SessionKey, Certificate};
pub use types::{
    EncryptOptions, DecryptOptions, EncryptResult,
    FetchKeysOptions, DerivedKeysOptions,
    KeyServerConfig, KeyCacheKey,
};

// Re-export important external types for convenience
pub use sui_types::base_types::{SuiAddress, ObjectID};

// Note: SuiClient integration will be added when sui-sdk is available


// Internal modules
mod client;
mod config;
mod error;
pub mod key_server;
mod servers;
mod session_key;
pub mod types;
pub mod utils;


// Note: test_utils module will be added when test-utils feature is fully implemented
// #[cfg(feature = "test-utils")]
// #[cfg_attr(docsrs, doc(cfg(feature = "test-utils")))]
// pub mod test_utils;

// Version information
/// The version of this crate
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

// Re-export server configurations
pub use servers::{
    mysten_testnet_servers, mysten_mainnet_servers, 
    local_development_servers, default_servers
};