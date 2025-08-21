//! Error types and handling for the Seal SDK
//!
//! This module provides comprehensive error handling that matches the
//! TypeScript SDK error patterns while leveraging Rust's type system.

use thiserror::Error;

/// Result type alias for Seal SDK operations
pub type SealResult<T> = Result<T, SealError>;

/// Comprehensive error type for all Seal SDK operations
#[derive(Error, Debug, Clone)]
pub enum SealError {
    /// Configuration errors
    #[error("Configuration error: {message}")]
    Configuration { 
        /// Error message
        message: String 
    },

    /// Authentication and session errors
    #[error("Authentication error: {message}")]
    Authentication { 
        /// Error message
        message: String 
    },

    /// Session key expired or invalid
    #[error("Session key expired or invalid: {message}")]
    ExpiredSessionKey { 
        /// Error message
        message: String 
    },

    /// Invalid personal message signature
    #[error("Invalid personal message signature: {message}")]
    InvalidPersonalMessageSignature { 
        /// Error message
        message: String 
    },

    /// Server communication errors
    #[error("Server communication error: {server_url}: {message}")]
    ServerCommunication { 
        /// Server URL that failed
        server_url: String,
        /// Error message
        message: String,
        /// Optional HTTP status code
        status_code: Option<u16>,
    },

    /// No access to encrypted data
    #[error("No access to encrypted data: {message}")]
    NoAccess { 
        /// Error message
        message: String 
    },

    /// Invalid threshold configuration
    #[error("Invalid threshold: need {required}, have {available}")]
    InvalidThreshold { 
        /// Required threshold
        required: u8,
        /// Available servers
        available: u8,
    },

    /// Inconsistent key servers
    #[error("Inconsistent key servers: {message}")]
    InconsistentKeyServers { 
        /// Error message
        message: String 
    },

    /// Invalid PTB (Programmable Transaction Block)
    #[error("Invalid PTB: {message}")]
    InvalidPTB { 
        /// Error message
        message: String 
    },

    /// Cryptographic operation errors
    #[error("Cryptographic error: {message}")]
    Cryptographic { 
        /// Error message
        message: String 
    },

    /// Encryption/decryption failures
    #[error("Encryption/decryption failed: {message}")]
    EncryptionDecryption { 
        /// Error message
        message: String 
    },

    /// Serialization/deserialization errors
    #[error("Serialization error: {message}")]
    Serialization { 
        /// Error message
        message: String 
    },

    /// Network and HTTP errors
    #[error("Network error: {message}")]
    Network { 
        /// Error message
        message: String 
    },

    /// Timeout errors
    #[error("Operation timed out: {message}")]
    Timeout { 
        /// Error message
        message: String 
    },

    /// General errors for unexpected cases
    #[error("General error: {message}")]
    General { 
        /// Error message
        message: String 
    },


    /// Validation errors
    #[error("Validation error: {message}")]
    Validation { 
        /// Error message
        message: String 
    },
}

impl SealError {
    /// Create a configuration error
    pub fn configuration(message: impl Into<String>) -> Self {
        Self::Configuration { 
            message: message.into() 
        }
    }

    /// Create an authentication error
    pub fn authentication(message: impl Into<String>) -> Self {
        Self::Authentication { 
            message: message.into() 
        }
    }

    /// Create a validation error
    pub fn validation(message: impl Into<String>) -> Self {
        Self::Validation {
            message: message.into()
        }
    }

    /// Create a serialization error
    pub fn serialization(message: impl Into<String>) -> Self {
        Self::Serialization {
            message: message.into()
        }
    }

    /// Create a server communication error
    pub fn server_communication(
        server_url: impl Into<String>, 
        message: impl Into<String>,
        status_code: Option<u16>
    ) -> Self {
        Self::ServerCommunication { 
            server_url: server_url.into(),
            message: message.into(),
            status_code,
        }
    }

    /// Create a cryptographic error
    pub fn cryptographic(message: impl Into<String>) -> Self {
        Self::Cryptographic { 
            message: message.into() 
        }
    }

    /// Create a network error
    pub fn network(message: impl Into<String>) -> Self {
        Self::Network { 
            message: message.into() 
        }
    }

    /// Create a general error
    pub fn general(message: impl Into<String>) -> Self {
        Self::General { 
            message: message.into() 
        }
    }

    /// Check if this is a retriable error
    pub fn is_retriable(&self) -> bool {
        matches!(self, 
            SealError::ServerCommunication { .. } |
            SealError::Network { .. } |
            SealError::Timeout { .. }
        )
    }

    /// Check if this is a client error (4xx HTTP equivalent)
    pub fn is_client_error(&self) -> bool {
        matches!(self,
            SealError::Authentication { .. } |
            SealError::ExpiredSessionKey { .. } |
            SealError::InvalidPersonalMessageSignature { .. } |
            SealError::NoAccess { .. } |
            SealError::InvalidThreshold { .. } |
            SealError::InvalidPTB { .. } |
            SealError::Validation { .. }
        )
    }

    /// Check if this is a server error (5xx HTTP equivalent)
    pub fn is_server_error(&self) -> bool {
        matches!(self,
            SealError::ServerCommunication { status_code: Some(code), .. } if *code >= 500
        )
    }
}

// Convert from common error types
impl From<reqwest::Error> for SealError {
    fn from(error: reqwest::Error) -> Self {
        if error.is_timeout() {
            SealError::Timeout {
                message: error.to_string(),
            }
        } else if error.is_connect() {
            SealError::Network {
                message: format!("Connection failed: {}", error),
            }
        } else {
            SealError::Network {
                message: error.to_string(),
            }
        }
    }
}

impl From<serde_json::Error> for SealError {
    fn from(error: serde_json::Error) -> Self {
        SealError::Serialization {
            message: error.to_string(),
        }
    }
}

impl From<bcs::Error> for SealError {
    fn from(error: bcs::Error) -> Self {
        SealError::Serialization {
            message: format!("BCS error: {}", error),
        }
    }
}

impl From<base64::DecodeError> for SealError {
    fn from(error: base64::DecodeError) -> Self {
        SealError::Serialization {
            message: format!("Base64 decode error: {}", error),
        }
    }
}

impl From<hex::FromHexError> for SealError {
    fn from(error: hex::FromHexError) -> Self {
        SealError::Serialization {
            message: format!("Hex decode error: {}", error),
        }
    }
}

impl From<url::ParseError> for SealError {
    fn from(error: url::ParseError) -> Self {
        SealError::Configuration {
            message: format!("Invalid URL: {}", error),
        }
    }
}

// For crypto crate errors
impl From<anyhow::Error> for SealError {
    fn from(error: anyhow::Error) -> Self {
        SealError::Cryptographic {
            message: error.to_string(),
        }
    }
}

/// Helper function to create majority error from multiple failures
/// This matches the TypeScript SDK's toMajorityError function
pub fn to_majority_error(errors: &[SealError]) -> SealError {
    if errors.is_empty() {
        return SealError::general("No errors provided");
    }

    // Count error types
    let mut counts = std::collections::HashMap::new();
    for error in errors {
        let error_type = std::mem::discriminant(error);
        *counts.entry(error_type).or_insert(0) += 1;
    }

    // Find the most common error type
    let (most_common_discriminant, _) = counts
        .into_iter()
        .max_by_key(|(_, count)| *count)
        .unwrap();

    // Return the first error of the most common type
    errors
        .iter()
        .find(|error| std::mem::discriminant(*error) == most_common_discriminant)
        .unwrap()
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_creation() {
        let error = SealError::configuration("Invalid server URL");
        assert!(matches!(error, SealError::Configuration { .. }));
        assert_eq!(error.to_string(), "Configuration error: Invalid server URL");
    }

    #[test]
    fn test_error_retriability() {
        let network_error = SealError::network("Connection failed");
        assert!(network_error.is_retriable());

        let auth_error = SealError::authentication("Invalid signature");
        assert!(!auth_error.is_retriable());
        assert!(auth_error.is_client_error());
    }

    #[test]
    fn test_majority_error() {
        let errors = vec![
            SealError::authentication("Error 1"),
            SealError::authentication("Error 2"), 
            SealError::network("Error 3"),
        ];

        let majority = to_majority_error(&errors);
        assert!(matches!(majority, SealError::Authentication { .. }));
    }
}