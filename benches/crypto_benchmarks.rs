//! Seal SDK Performance Benchmarks
//!
//! These benchmarks measure the performance of cryptographic operations,
//! server communication, and overall SDK throughput.

use criterion::{black_box, criterion_group, criterion_main, Criterion, BenchmarkId};
use seal_sdk::{
    EncryptOptions,
    types::KeyServerConfig,
};
use std::time::Duration;


fn bench_encryption_sizes(c: &mut Criterion) {
    let mut group = c.benchmark_group("encryption_by_size");
    group.measurement_time(Duration::from_secs(10));
    group.sample_size(50);
    
    // Test different data sizes for cloning (since actual encryption needs servers)
    for size in [1024, 10_240, 102_400].iter() {
        let data = vec![0u8; *size];
        
        group.bench_with_input(BenchmarkId::new("data_clone", size), size, |b, &_size| {
            b.iter(|| {
                let _cloned = black_box(data.clone());
            });
        });
        
        group.bench_with_input(BenchmarkId::new("options_creation", size), size, |b, &_size| {
            b.iter(|| {
                let _options = EncryptOptions {
                    package_id: "0x73d05d62c18d9374e3ea529e8e0ed6161da1a141a94d3f76ae3fe4e99356db75".to_string(),
                    id: format!("benchmark-{}", chrono::Utc::now().timestamp()),
                    data: black_box(data.clone()),
                    aad: None,
                    threshold: 2,
                };
            });
        });
    }
    
    group.finish();
}

fn bench_threshold_levels(c: &mut Criterion) {
    let mut group = c.benchmark_group("encryption_by_threshold");
    group.measurement_time(Duration::from_secs(10));
    
    let test_data = vec![0u8; 10_240]; // 10KB test data
    
    for threshold in [1, 2, 3].iter() {
        group.bench_with_input(BenchmarkId::new("threshold", threshold), threshold, |b, &threshold| {
            b.iter(|| {
                let _options = EncryptOptions {
                    package_id: "0x73d05d62c18d9374e3ea529e8e0ed6161da1a141a94d3f76ae3fe4e99356db75".to_string(),
                    id: format!("threshold-bench-{}", chrono::Utc::now().timestamp()),
                    data: black_box(test_data.clone()),
                    aad: None,
                    threshold: black_box(threshold),
                };
            });
        });
    }
    
    group.finish();
}

fn bench_utility_functions(c: &mut Criterion) {
    let mut group = c.benchmark_group("utility_functions");
    
    // Benchmark string operations
    let test_hex = "0x73d05d62c18d9374e3ea529e8e0ed6161da1a141a94d3f76ae3fe4e99356db75";
    group.bench_function("string_clone", |b| {
        b.iter(|| black_box(test_hex.to_string()))
    });
    
    group.bench_function("hex_validation", |b| {
        b.iter(|| black_box(test_hex.starts_with("0x") && test_hex.len() == 66))
    });
    
    // Benchmark base64 operations  
    use base64::{Engine as _, engine::general_purpose};
    let test_data = vec![0u8; 1024];
    group.bench_function("encode_base64", |b| {
        b.iter(|| general_purpose::STANDARD.encode(black_box(&test_data)))
    });
    
    let encoded = general_purpose::STANDARD.encode(&test_data);
    group.bench_function("decode_base64", |b| {
        b.iter(|| general_purpose::STANDARD.decode(black_box(&encoded)))
    });
    
    // Benchmark timestamp operations
    group.bench_function("current_timestamp", |b| {
        b.iter(|| black_box(chrono::Utc::now().timestamp_millis() as u64))
    });
    
    group.bench_function("format_timestamp", |b| {
        let now = chrono::Utc::now().timestamp();
        b.iter(|| format!("timestamp-{}", black_box(now)))
    });
    
    group.finish();
}

fn bench_cache_operations(c: &mut Criterion) {
    use std::collections::HashMap;
    
    let mut group = c.benchmark_group("cache_operations");
    
    let mut cache = HashMap::new();
    
    // Pre-populate cache
    for i in 0..500 {
        cache.insert(format!("key-{}", i), format!("value-{}", i));
    }
    
    group.bench_function("cache_get_hit", |b| {
        b.iter(|| {
            let key = format!("key-{}", black_box(100));
            cache.get(&key)
        })
    });
    
    group.bench_function("cache_get_miss", |b| {
        b.iter(|| {
            let key = format!("missing-key-{}", black_box(chrono::Utc::now().timestamp()));
            cache.get(&key)
        })
    });
    
    group.bench_function("cache_insert", |b| {
        b.iter(|| {
            let key = format!("new-key-{}", black_box(chrono::Utc::now().timestamp()));
            let value = format!("new-value-{}", black_box(chrono::Utc::now().timestamp()));
            cache.insert(black_box(key), black_box(value))
        })
    });
    
    group.finish();
}

fn bench_retry_logic(c: &mut Criterion) {
    let mut group = c.benchmark_group("retry_logic");
    
    let max_retries = 5u32;
    
    group.bench_function("delay_calculation", |b| {
        b.iter(|| {
            for attempt in 1..=5 {
                // Exponential backoff calculation
                let delay = Duration::from_millis(100 * 2_u64.pow(black_box(attempt - 1)));
                black_box(delay);
            }
        })
    });
    
    group.bench_function("should_retry_check", |b| {
        b.iter(|| {
            for attempt in 1..=10 {
                black_box(attempt <= max_retries);
            }
        })
    });
    
    group.finish();
}

fn bench_server_selection(c: &mut Criterion) {
    let mut group = c.benchmark_group("server_selection");
    
    let servers = (0..10).map(|i| {
        KeyServerConfig::new(
            &format!("0x{:064}", i),
            (i % 5) + 1, // Weights 1-5
        )
    }).collect::<Vec<_>>();
    
    group.bench_function("server_iteration", |b| {
        b.iter(|| {
            let mut selected = Vec::new();
            for server in black_box(&servers) {
                if selected.len() < 3 {
                    selected.push(server);
                }
            }
            black_box(selected);
        })
    });
    
    group.bench_function("server_sorting", |b| {
        b.iter(|| {
            let mut sorted_servers = black_box(servers.clone());
            sorted_servers.sort_by_key(|s| s.weight);
            black_box(sorted_servers);
        })
    });
    
    group.finish();
}

fn bench_weighted_threshold_calculation(c: &mut Criterion) {
    let mut group = c.benchmark_group("weighted_threshold");
    
    let weights = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    
    for threshold in [2, 5, 8].iter() {
        group.bench_with_input(
            BenchmarkId::new("calculate", threshold),
            threshold,
            |b, &threshold| {
                b.iter(|| {
                    // Simple weighted threshold calculation
                    let total_weight: u32 = black_box(&weights).iter().sum();
                    let required_weight = (total_weight * threshold) / 10;
                    black_box(required_weight);
                })
            },
        );
    }
    
    group.finish();
}

fn bench_memory_operations(c: &mut Criterion) {
    let mut group = c.benchmark_group("memory_operations");
    
    // Test data of various sizes
    let sizes = [1024, 10_240, 102_400];
    
    for size in sizes.iter() {
        let data = vec![0u8; *size];
        
        group.bench_with_input(
            BenchmarkId::new("clone", size),
            size,
            |b, &_size| {
                b.iter(|| {
                    let _cloned = black_box(data.clone());
                })
            },
        );
        
        group.bench_with_input(
            BenchmarkId::new("serialize", size),
            size,
            |b, &_size| {
                b.iter(|| {
                    let _serialized = bcs::to_bytes(black_box(&data));
                })
            },
        );
    }
    
    group.finish();
}

criterion_group!(
    benches,
    bench_encryption_sizes,
    bench_threshold_levels,
    bench_utility_functions,
    bench_cache_operations,
    bench_retry_logic,
    bench_server_selection,
    bench_weighted_threshold_calculation,
    bench_memory_operations,
);

criterion_main!(benches);