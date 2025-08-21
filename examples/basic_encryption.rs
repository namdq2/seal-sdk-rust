//! Basic encryption example
//!
//! This example demonstrates basic encryption and decryption using the Seal SDK
//! with mock data. This is useful for understanding the API without requiring
//! actual server connections or Sui wallets.

use seal_sdk::{
    SealClient, SealClientConfig, EncryptOptions,
};
use std::error::Error;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    // Initialize logging
    tracing_subscriber::fmt().init();

    println!("🚀 Seal SDK - Basic Encryption Example");
    println!("=====================================");

    // Create client with default configuration (uses Mysten Labs testnet servers)
    println!("📡 Initializing Seal client with default servers...");
    let client = SealClient::new(SealClientConfig::default()).await?;

    // Example data to encrypt
    let secret_message = b"Hello from Seal SDK! This is a secret message.";
    let package_id = "0x73d05d62c18d9374e3ea529e8e0ed6161da1a141a94d3f76ae3fe4e99356db75";
    let file_id = "my-secret-document";

    println!("🔒 Encrypting data...");
    println!("   Message: {:?}", String::from_utf8_lossy(secret_message));
    println!("   Package ID: {}", package_id);
    println!("   File ID: {}", file_id);

    // Encrypt the data
    let encrypt_result = client.encrypt(EncryptOptions {
        package_id: package_id.to_string(),
        id: file_id.to_string(),
        data: secret_message.to_vec(),
        aad: Some(b"additional-authenticated-data".to_vec()),
        threshold: 2, // Need 2 servers to decrypt
    }).await?;

    println!("✅ Encryption successful!");
    println!("   Encrypted size: {} bytes", encrypt_result.encrypted_object.len());
    println!("   Symmetric key: {} bytes", encrypt_result.symmetric_key.len());
    println!("   Threshold: {}", encrypt_result.metadata.threshold);
    println!("   Key servers: {}", encrypt_result.metadata.key_server_count);
    println!("   Encrypted at: {}", encrypt_result.metadata.encrypted_at);

    // Note: For decryption, you would need:
    // 1. A Sui wallet with the appropriate private key
    // 2. A valid session key signed by that wallet
    // 3. Transaction bytes that prove your right to decrypt

    println!("\n📋 Decryption Requirements:");
    println!("   • Sui wallet with signing capability");
    println!("   • Valid session key with TTL");
    println!("   • Transaction bytes proving access rights");
    println!("   • See server_integration.rs example for complete flow");

    // Display client statistics
    let stats = client.get_stats();
    println!("\n📊 Client Statistics:");
    println!("   Encryptions: {}", stats.encryptions);
    println!("   Decryptions: {}", stats.decryptions);
    println!("   Cache hits: {}", stats.cache_hits);
    println!("   Cache misses: {}", stats.cache_misses);

    // Display server health
    let health = client.get_server_health();
    println!("\n🏥 Server Health:");
    for (server_id, health) in health {
        println!("   {} - Healthy: {} ({}ms)", 
                 &server_id[..10], health.healthy, 
                 health.response_time_ms.unwrap_or(0));
    }

    println!("\n✨ Example completed successfully!");

    Ok(())
}